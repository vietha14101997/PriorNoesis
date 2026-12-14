//! Kotlin IR graph builder, M-CONV taint & 9-subfamily resolver (`I1`..`C6`),
//! incremental dependency/waiter invalidation (`kt:`), and lossless `KTIRV` v1 per-file codec.

use crate::compact_ir::PartitionEdge;
use crate::ast_v2::KOTLIN_GRAMMAR_EPOCH;
use crate::export_index::SummaryLookup;
use crate::partition_driver::{DependencyKeyRows, DependencyKeySet, ResolverVec};
use crate::resource::{ResourceBudgetError, ResourceGovernor};
#[cfg(any(test, feature = "compact-test-support"))]
use crate::ir::GraphIr;
use crate::ir::{
    EdgeProvenanceKind, FileInvalidationRecord, FileIrSummary, IncrementalUpdateReport,
    InvalidationReason, IrIdentityStability, IrInvariantError,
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
#[cfg(any(test, feature = "compact-test-support"))]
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
struct FileResolutionOutput<E = Vec<PartitionEdge>, U = Vec<UnresolvedReference>, D = BTreeSet<String>> {
    nodes: Vec<IrNodeDto>,
    edges: E,
    unresolved: U,
    file_deps: D,
    waiter_keys: D,
    summary: FileIrSummary,
    file_resolution_fp: String,
    resolution_fp: String,
}

#[derive(Debug, Clone)]
#[cfg(any(test, feature = "compact-test-support"))]
pub struct KotlinGraphBuilder {
    extractions: BTreeMap<String, KotlinFileExtraction>,
    per_file: BTreeMap<String, FileResolutionOutput>,
    inventory: KotlinPhysicalInventory,
    graph: GraphIr,
}

#[cfg(any(test, feature = "compact-test-support"))]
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

        let (mut dirty_files, invalidated_waiters) = kotlin_invalidated_files(
            &self.extractions, &next_extractions, &self.inventory, &next_inv, &removed_or_changed,
        );
        for path in &removed_or_changed {
            if let Some(dependents) = self.graph.dependencies.reverse_deps.get(path) {
                dirty_files.extend(dependents.iter().filter(|path| next_extractions.contains_key(*path)).cloned());
            }
        }
        for (key, waiters) in &self.graph.dependencies.unresolved_module_waiters {
            if invalidated_waiters.contains(key) {
                dirty_files.extend(waiters.iter().filter(|path| next_extractions.contains_key(*path)).cloned());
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

        validate_kt_cache_headers(entries.iter().copied())?;

        let mut expected_inv: Option<KotlinPhysicalInventory> = None;
        for entry in entries {
            let (ext, res) = decode_verified_kt_file(
                entry, max_blob_bytes, max_total_bytes, decoded_acc, &mut expected_inv,
            )?;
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
            out.push(encode_cache_row(rel, ext, res, &self.inventory, None)?);
        }
        Ok(out)
    }
}

#[cfg(any(test, feature = "compact-test-support"))]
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

/// Names used only to diagnose a declaration that exists beyond the caller's
/// visibility boundary. Keep path ordering for the legacy first-match rule.
type KotlinForeignExports<'a> = BTreeMap<String, Vec<(&'a str, &'a str, &'a str)>>;

type KotlinDecl<'a> = (&'a KotlinFileExtraction, &'a KotlinSymbol);

struct KotlinDeclRows<'a> {
    rows: Vec<(usize, KotlinDecl<'a>)>,
    _admission: Option<crate::resource::AdmissionGuard>,
}

impl<'a> KotlinDeclRows<'a> {
    fn new(
        count: usize, governor: Option<&ResourceGovernor>, resource: &'static str,
    ) -> Result<Self, ResourceBudgetError> {
        if let Some(governor) = governor {
            let admission = crate::partition_driver::admit_working_set(
                &mut governor.clone(), resource, &[(count, std::mem::size_of::<(usize, KotlinDecl<'_>)>())],
            )?;
            let rows = crate::resource::allocate_admitted_vec(count, "compact-builder", resource)?;
            return Ok(Self { rows, _admission: Some(admission) });
        }
        Ok(Self { rows: Vec::new(), _admission: None })
    }

    fn push(&mut self, declaration: KotlinDecl<'a>) {
        self.rows.push((self.rows.len(), declaration));
    }

    fn order(&mut self, compare: impl Fn(KotlinDecl<'a>, KotlinDecl<'a>) -> std::cmp::Ordering) {
        self.rows.sort_unstable_by(|&(left_ordinal, left), &(right_ordinal, right)| {
            compare(left, right).then_with(|| left_ordinal.cmp(&right_ordinal))
        });
    }

    fn matching(&self, compare: impl Fn(KotlinDecl<'a>) -> std::cmp::Ordering) -> &[(usize, KotlinDecl<'a>)] {
        let start = self.rows.partition_point(|&(_, declaration)| compare(declaration).is_lt());
        let count = self.rows[start..].partition_point(|&(_, declaration)| compare(declaration).is_eq());
        &self.rows[start..start + count]
    }

    fn package(
        &self, root: &RootKey, package: &str, name: &str,
    ) -> Option<impl ExactSizeIterator<Item = KotlinDecl<'a>> + Clone + '_> {
        let key = (root.module_prefix.as_str(), root.source_set.as_str(), package, name);
        let rows = self.matching(|decl| kotlin_package_key(decl).cmp(&key));
        (!rows.is_empty()).then(|| rows.iter().map(|&(_, decl)| decl))
    }

    fn qualified(
        &self, root: &RootKey, name: &str,
    ) -> Option<impl ExactSizeIterator<Item = KotlinDecl<'a>> + Clone + '_> {
        let root = (root.module_prefix.as_str(), root.source_set.as_str());
        let rows = self.matching(|decl| kotlin_root_key(decl.0).cmp(&root)
            .then_with(|| compare_kotlin_parts(&kotlin_qualified_parts(decl), &[name])));
        (!rows.is_empty()).then(|| rows.iter().map(|&(_, decl)| decl))
    }

}

fn kotlin_root_key(ext: &KotlinFileExtraction) -> (&str, &str) {
    match &ext.source_root {
        KotlinSourceRoot::Clean { module_prefix, source_set } => (module_prefix, source_set),
        _ => unreachable!("only clean roots enter Kotlin provider indexes"),
    }
}

fn kotlin_package_key(decl: KotlinDecl<'_>) -> (&str, &str, &str, &str) {
    let (module, source_set) = kotlin_root_key(decl.0);
    (module, source_set, decl.0.package_name.as_str(), decl.1.name.as_str())
}

fn kotlin_qualified_parts(decl: KotlinDecl<'_>) -> [&str; 3] {
    let package = decl.0.package_name.as_str();
    if package.is_empty() || package == "<module>" {
        ["", "", decl.1.name.as_str()]
    } else {
        [package, ".", decl.1.name.as_str()]
    }
}

fn compare_kotlin_qualified(left: KotlinDecl<'_>, right: KotlinDecl<'_>) -> std::cmp::Ordering {
    kotlin_root_key(left.0).cmp(&kotlin_root_key(right.0))
        .then_with(|| compare_kotlin_parts(&kotlin_qualified_parts(left), &kotlin_qualified_parts(right)))
}

fn kotlin_member_key(decl: KotlinDecl<'_>) -> [&str; 3] {
    [decl.0.rel_path.as_str(), "::", decl.1.container.as_deref().expect("indexed Kotlin member")]
}

fn compare_kotlin_parts(left: &[&str], right: &[&str]) -> std::cmp::Ordering {
    left.iter().flat_map(|part| part.bytes()).cmp(right.iter().flat_map(|part| part.bytes()))
}

enum KotlinBase<'a> {
    Resolved(&'a str),
    Unresolved,
    Delegated,
}

#[derive(Default)]
struct KotlinHeritage<'a> {
    rows: Vec<(usize, &'a str, KotlinBase<'a>)>,
    _admission: Option<crate::resource::AdmissionGuard>,
}

impl<'a> KotlinHeritage<'a> {
    fn get(&self, owner: &str) -> &[(usize, &'a str, KotlinBase<'a>)] {
        let start = self.rows.partition_point(|(_, key, _)| *key < owner);
        let count = self.rows[start..].partition_point(|(_, key, _)| *key == owner);
        &self.rows[start..start + count]
    }
}

struct WorkspaceIndex<'a> {
    extractions: &'a dyn SummaryLookup<KotlinFileExtraction>,
    query_governor: Option<ResourceGovernor>,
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
    top_level_by_pkg_name: KotlinDeclRows<'a>,
    /// (RootKey, fq_name) -> Vec<(&KotlinFileExtraction, &KotlinSymbol)>
    top_level_by_fq: KotlinDeclRows<'a>,
    /// (RootKey, pkg, class_simple) -> Vec<(&KotlinFileExtraction, &KotlinSymbol)>
    types_by_pkg_name: KotlinDeclRows<'a>,
    /// (RootKey, fq_type) -> Vec<(&KotlinFileExtraction, &KotlinSymbol)>
    types_by_fq: KotlinDeclRows<'a>,
    /// class_key -> (&KotlinFileExtraction, &KotlinSymbol)
    symbol_by_key: KotlinDeclRows<'a>,
    /// Direct bases and unsupported heritage, ordered by owner and traversal ordinal.
    heritage: KotlinHeritage<'a>,
    /// class_key -> has explicit companion object
    companion_by_class: BTreeMap<String, String>,
    /// container_key -> Vec<&KotlinSymbol> (methods, constructors, properties)
    members_by_container: KotlinDeclRows<'a>,
}

impl<'a> WorkspaceIndex<'a> {
    #[cfg(any(test, feature = "compact-test-support"))]
    fn build(
        extractions: &'a dyn SummaryLookup<KotlinFileExtraction>,
        inventory: &KotlinPhysicalInventory,
    ) -> Self {
        Self::build_with_governor(extractions, inventory, None)
            .expect("unmetered Kotlin workspace index")
    }

    fn build_with_governor(
        extractions: &'a dyn SummaryLookup<KotlinFileExtraction>,
        inventory: &KotlinPhysicalInventory,
        governor: Option<&ResourceGovernor>,
    ) -> Result<Self, ResourceBudgetError> {
        let governor = governor.filter(|owner| owner.uses_exact_vec_layouts());
        const SYMBOLS: &str = "kotlin-index-symbols";
        const MEMBERS: &str = "kotlin-index-members";
        let mut symbol_count = 0;
        let mut member_count = 0;
        let mut top_level_count = 0;
        let mut type_count = 0;
        if governor.is_some() {
            for (_, ext) in extractions.iter_items() {
                if matches!(ext.source_root, KotlinSourceRoot::Clean { .. }) {
                    if ext.poisoned_header {
                        continue;
                    }
                    for symbol in &ext.symbols {
                        if symbol.container.is_some() && symbol.kind != "module" {
                            member_count = crate::partition_driver::add_work(member_count, 1, MEMBERS)?;
                        } else if symbol.container.is_none() {
                            if matches!(symbol.kind.as_str(), "function" | "class" | "object") {
                                top_level_count = crate::partition_driver::add_work(
                                    top_level_count, 1, "kotlin-index-top-level-package",
                                )?;
                            }
                            if matches!(symbol.kind.as_str(), "class" | "interface" | "object") {
                                type_count = crate::partition_driver::add_work(type_count, 1, "kotlin-index-type-package")?;
                            }
                        }
                    }
                }
                symbol_count = crate::partition_driver::add_work(symbol_count, ext.symbols.len(), SYMBOLS)?;
            }
        }
        let mut symbol_by_key = KotlinDeclRows::new(symbol_count, governor, SYMBOLS)?;
        let mut members_by_container = KotlinDeclRows::new(member_count, governor, MEMBERS)?;
        let mut top_level_by_pkg_name = KotlinDeclRows::new(top_level_count, governor, "kotlin-index-top-level-package")?;
        let mut top_level_by_fq = KotlinDeclRows::new(top_level_count, governor, "kotlin-index-top-level-qualified")?;
        let mut types_by_pkg_name = KotlinDeclRows::new(type_count, governor, "kotlin-index-type-package")?;
        let mut types_by_fq = KotlinDeclRows::new(type_count, governor, "kotlin-index-type-qualified")?;
        let mut kmp_modules = BTreeSet::new();
        let mut expect_actual_modules = BTreeSet::new();
        let mut global_expect_actual = false;
        let mut kmp_dep_paths_by_mod: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut rejected_kmp_paths_by_mod: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut expect_actual_dep_paths_by_mod: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut global_expect_actual_dep_paths: BTreeSet<String> = BTreeSet::new();
        let mut rejected_paths_by_root: BTreeMap<RootKey, BTreeSet<String>> = BTreeMap::new();
        let mut java_paths_by_root: BTreeMap<RootKey, BTreeSet<String>> = BTreeMap::new();

        for (_, ext) in extractions.iter_items() {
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
        let mut foreign_exports = KotlinForeignExports::new();
        let mut source_sets_by_module_name: BTreeMap<(&str, &str), BTreeSet<&str>> = BTreeMap::new();
        let mut companion_by_class = BTreeMap::new();

        for (_, ext) in extractions.iter_items() {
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
                        symbol_by_key.push((ext, sym));
                        if sym.kind == "module" {
                            continue;
                        }
                        if sym.container.is_none() {
                            if matches!(sym.kind.as_str(), "class" | "interface" | "object") {
                                types_by_pkg_name.push((ext, sym));
                                types_by_fq.push((ext, sym));
                            }
                            if matches!(sym.kind.as_str(), "function" | "class" | "object") {
                                top_level_by_pkg_name.push((ext, sym));
                                top_level_by_fq.push((ext, sym));
                            }
                        } else if let Some(ref cont) = sym.container {
                            if sym.is_companion {
                                let parent = format!("{}::{cont}#class", ext.rel_path);
                                companion_by_class.insert(parent, sym.key.clone());
                            }
                            members_by_container.push((ext, sym));
                        }
                    }
                }
            } else {
                for sym in &ext.symbols {
                    symbol_by_key.push((ext, sym));
                }
            }
        }

        symbol_by_key.order(|left, right| left.1.key.cmp(&right.1.key));
        members_by_container.order(|left, right| compare_kotlin_parts(&kotlin_member_key(left), &kotlin_member_key(right)));
        top_level_by_pkg_name.order(|left, right| kotlin_package_key(left).cmp(&kotlin_package_key(right)));
        types_by_pkg_name.order(|left, right| kotlin_package_key(left).cmp(&kotlin_package_key(right)));
        top_level_by_fq.order(compare_kotlin_qualified);
        types_by_fq.order(compare_kotlin_qualified);
        let mut idx = Self {
            extractions,
            query_governor: governor.cloned(),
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
            heritage: KotlinHeritage::default(),
            companion_by_class,
            members_by_container,
        };
        idx.precompute_heritage(governor)?;
        Ok(idx)
    }

    fn precompute_heritage(&mut self, governor: Option<&ResourceGovernor>) -> Result<(), ResourceBudgetError> {
        const RESOURCE: &str = "kotlin-index-heritage";
        let mut admission = None;
        let mut rows = if let Some(governor) = governor {
            let count = self.extractions.iter_items().try_fold(0, |count, (_, ext)| {
                crate::partition_driver::add_work(count, ext.supertypes.len(), RESOURCE)
            })?;
            admission = Some(crate::partition_driver::admit_working_set(
                &mut governor.clone(), RESOURCE,
                &[(count, std::mem::size_of::<(usize, &str, KotlinBase<'_>)>())],
            )?);
            crate::resource::allocate_admitted_vec(count, "compact-builder", RESOURCE)?
        } else {
            Vec::new()
        };
        // One file owns the root spelling while its heritage queries run.
        let mut root_width = 0;
        for (_, ext) in self.extractions.iter_items() {
            if let KotlinSourceRoot::Clean { module_prefix, source_set } = &ext.source_root {
                root_width = root_width.max(crate::partition_driver::add_work(
                    module_prefix.len(), source_set.len(), "kotlin-heritage-root",
                )?);
            }
        }
        let _query = governor.map(|owner| crate::partition_driver::admit_working_set(
            &mut owner.clone(), "kotlin-heritage-root", &[(1, root_width)],
        )).transpose()?;
        for (_, ext) in self.extractions.iter_items() {
            if self.taint_for(ext).is_some() || ext.poisoned_header {
                continue;
            }
            for sup in &ext.supertypes {
                let base = if sup.is_delegated_by {
                    KotlinBase::Delegated
                } else {
                    match resolve_type_ref_with_diagnostics(ext, &sup.raw_type_name, self, false) {
                        Ok((_, symbol)) => KotlinBase::Resolved(symbol.key.as_str()),
                        Err(_) => KotlinBase::Unresolved,
                    }
                };
                rows.push((rows.len(), sup.owner_class_key.as_str(), base));
            }
        }
        rows.sort_unstable_by(|(left_index, left, _), (right_index, right, _)| {
            left.cmp(right).then_with(|| left_index.cmp(right_index))
        });
        self.heritage = KotlinHeritage { rows, _admission: admission };
        Ok(())
    }

    fn direct_bases(&self, owner: &str) -> impl Iterator<Item = &'a str> + Clone + '_ {
        self.heritage.get(owner).iter().filter_map(|(_, _, base)| match base {
            KotlinBase::Resolved(key) => Some(*key),
            KotlinBase::Unresolved | KotlinBase::Delegated => None,
        })
    }

    fn has_unresolved_base(&self, owner: &str) -> bool {
        self.heritage.get(owner).iter().any(|(_, _, base)| !matches!(base, KotlinBase::Resolved(_)))
    }

    fn has_delegated_base(&self, owner: &str) -> bool {
        self.heritage.get(owner).iter().any(|(_, _, base)| matches!(base, KotlinBase::Delegated))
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

    fn symbol_by_key(&self, key: &str) -> Option<KotlinDecl<'a>> {
        self.symbol_by_key.matching(|(_, symbol)| symbol.key.as_str().cmp(key))
            .last().map(|&(_, declaration)| declaration)
    }

    fn members_of(&self, class_or_obj_key: &str) -> impl ExactSizeIterator<Item = KotlinDecl<'a>> + Clone + '_ {
        let rows = if let Some((file, rest)) = class_or_obj_key.split_once("::") {
            let qual = rest.split('#').next().unwrap_or(rest);
            let key = [file, "::", qual];
            self.members_by_container.matching(|decl| compare_kotlin_parts(&kotlin_member_key(decl), &key))
        } else {
            &[]
        };
        rows.iter().map(|&(_, declaration)| declaration)
    }

}

#[cfg(any(test, feature = "compact-test-support"))]
fn resolve_all(
    extractions: &dyn SummaryLookup<KotlinFileExtraction>,
    inventory: &KotlinPhysicalInventory,
) -> (BTreeMap<String, FileResolutionOutput>, GraphIr) {
    let ctx = WorkspaceIndex::build(extractions, inventory);
    let mut per_file = BTreeMap::new();
    for (rel, ext) in extractions.iter_items() {
        per_file.insert(rel.clone(), resolve_file(ext, &ctx));
    }
    let graph = assemble_graph(&per_file);
    (per_file, graph)
}

#[cfg(any(test, feature = "compact-test-support"))]
fn assemble_graph(per_file: &BTreeMap<String, FileResolutionOutput>) -> GraphIr {
    let mut g = GraphIr::default();
    for out in per_file.values() {
        for n in &out.nodes {
            g.nodes.insert(n.canonical_key.clone(), std::sync::Arc::new(n.compact_fields().to_legacy_node(&n.file_path)));
        }
        for e in &out.edges {
            g.edges.insert(std::sync::Arc::new(e.to_legacy_edge()));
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

fn source_node_fields<'a>(
    ext: &'a KotlinFileExtraction,
    symbol: &'a crate::kotlin_lang::KotlinSymbol,
    fingerprint: Option<&'a str>,
) -> crate::compact_ir::CompactNodeFields<'a> {
    crate::compact_ir::CompactNodeFields {
        canonical_key: &symbol.key,
        module_name: &ext.package_name,
        container: symbol.container.as_deref(),
        name: &symbol.name,
        qualified_name: &symbol.qualified_name,
        kind: &symbol.kind,
        start_line: symbol.start_line,
        end_line: symbol.end_line,
        identity_kind: if symbol.kind == "module" {
            NodeIdentityKind::Module
        } else {
            NodeIdentityKind::Symbol
        },
        identity_stability: symbol.identity_stability,
        has_parse_error: symbol.has_parse_error,
        ast_v2_fp: fingerprint,
        resolution_fp: &ext.body_fp,
        docstring: None,
    }
}

fn declaration_nodes(ext: &KotlinFileExtraction) -> impl Iterator<Item = IrNodeDto> + '_ {
    ext.symbols.iter().map(|symbol| {
        let fingerprint = symbol.fingerprint.as_ref().map(Fingerprint::as_storage_string);
        let node = source_node_fields(ext, symbol, fingerprint.as_deref());
        IrNodeDto {
            canonical_key: node.canonical_key.to_owned(),
            file_path: ext.rel_path.clone(),
            module_name: node.module_name.to_owned(),
            container: node.container.map(str::to_owned),
            name: node.name.to_owned(),
            qualified_name: node.qualified_name.to_owned(),
            kind: node.kind.to_owned(),
            start_line: node.start_line,
            end_line: node.end_line,
            is_module: node.identity_kind == NodeIdentityKind::Module,
            stability: u8::from(node.identity_stability != IrIdentityStability::DurableCanonical),
            has_parse_error: node.has_parse_error,
            resolution_fp: node.resolution_fp.to_owned(),
            ast_v2_fp: fingerprint,
        }
    })
}

fn resolve_file(ext: &KotlinFileExtraction, ctx: &WorkspaceIndex<'_>) -> FileResolutionOutput {
    let resolved = resolve_file_with_admission(ext, ctx, true, None).expect("unmetered Kotlin resolution");
    FileResolutionOutput {
        nodes: resolved.nodes,
        edges: resolved.edges.into_unmetered_rows(),
        unresolved: resolved.unresolved.into_unmetered_rows(),
        file_deps: resolved.file_deps.into_unmetered_keys(),
        waiter_keys: resolved.waiter_keys.into_unmetered_keys(),
        summary: resolved.summary,
        file_resolution_fp: resolved.file_resolution_fp,
        resolution_fp: resolved.resolution_fp,
    }
}

type CompactKotlinResolution = FileResolutionOutput<ResolverVec<PartitionEdge>, ResolverVec<UnresolvedReference>, DependencyKeySet>;

fn resolve_file_with_admission(
    ext: &KotlinFileExtraction,
    ctx: &WorkspaceIndex<'_>,
    emit_declarations: bool,
    mut governor: Option<&mut ResourceGovernor>,
) -> Result<CompactKotlinResolution, ResourceBudgetError> {
    let mut edges = ResolverVec::new(governor.as_deref_mut(), "resolver-edges")?;
    let mut unresolved = ResolverVec::new(governor.as_deref_mut(), "resolver-unresolved")?;
    let mut file_deps = DependencyKeySet::new(governor.as_deref_mut(), "resolver-dependency-files")?;
    let mut waiter_keys = DependencyKeySet::new(governor, "resolver-dependency-waiters")?;

    let taint = ctx.taint_for(ext);
    if taint.is_some() {
        if let Some(mod_prefix) = module_prefix_for_ext(ext) {
            if ctx.kmp_modules.contains(mod_prefix)
                || ctx.expect_actual_modules.contains(mod_prefix)
                || ctx.global_expect_actual
            {
                waiter_keys.record(&["kt:mod_taint:", mod_waiter_id(mod_prefix)])?;
            }
            if let Some(kmp_paths) = ctx.kmp_dep_paths_by_mod.get(mod_prefix) {
                for dep in kmp_paths {
                    if dep != &ext.rel_path {
                        file_deps.record(&[&dep])?;
                    }
                }
            }
            if let Some(exp_paths) = ctx.expect_actual_dep_paths_by_mod.get(mod_prefix) {
                for dep in exp_paths {
                    if dep != &ext.rel_path {
                        file_deps.record(&[&dep])?;
                    }
                }
            }
        } else if ctx.global_expect_actual {
            waiter_keys.record(&["kt:mod_taint:", mod_waiter_id("")])?;
        }
        for dep in &ctx.global_expect_actual_dep_paths {
            if dep != &ext.rel_path {
                file_deps.record(&[&dep])?;
            }
        }
        if let Some(rk) = WorkspaceIndex::root_key(ext) {
            if ctx.rejected_roots.contains(&rk) {
                waiter_keys.record(&["kt:root_rej:", mod_waiter_id(&rk.module_prefix), ":", &rk.source_set])?;
            }
            if ctx.java_roots.contains(&rk) {
                waiter_keys.record(&["kt:root_java:", mod_waiter_id(&rk.module_prefix), ":", &rk.source_set])?;
            }
        }
    }

    if !ext.poisoned_header {
        if let Some(taint_detail) = taint {
            for sup in &ext.supertypes {

                unresolved.try_push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(sup.owner_class_key.clone()),
                    line: sup.line,
                    kind: UnresolvedRefKind::Inheritance,
                    raw_target: sup.raw_type_name.clone(),
                    reason: UnresolvedRefReason::UnsupportedBuildConfig {
                        detail: taint_detail.to_string(),
                    },
                })?;
            }
            for cs in &ext.call_sites {

                let raw = call_raw_target(&cs.form);
                unresolved.try_push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: raw,
                    reason: UnresolvedRefReason::UnsupportedBuildConfig {
                        detail: taint_detail.to_string(),
                    },
                })?;
            }
        } else {
            resolve_supertypes(
                ext,
                ctx,
                &mut edges,
                &mut unresolved,
                &mut file_deps,
                &mut waiter_keys,

            )?;
            resolve_ctor_delegations(ext, ctx, &mut edges, &mut unresolved, &mut file_deps)?;
            resolve_call_sites(
                ext,
                ctx,
                &mut edges,
                &mut unresolved,
                &mut file_deps,
                &mut waiter_keys,

            )?;
        }
    }

    let nodes = if emit_declarations { declaration_nodes(ext).collect() } else { Vec::new() };

    unresolved.sort_and_dedup();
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
    edges: &mut ResolverVec<PartitionEdge>,
    unresolved: &mut ResolverVec<UnresolvedReference>,
    file_deps: &mut DependencyKeySet,
    waiter_keys: &mut DependencyKeySet,

) -> Result<(), ResourceBudgetError> {
    let owner_is_interface = ctx
        .symbol_by_key(ext.supertypes.first().map(|s| s.owner_class_key.as_str()).unwrap_or(""))
        .is_some_and(|(_, s)| s.is_interface);
    let _ = owner_is_interface;

    for sup in &ext.supertypes {

        if sup.is_delegated_by {
            unresolved.try_push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(sup.owner_class_key.clone()),
                line: sup.line,
                kind: UnresolvedRefKind::Inheritance,
                raw_target: sup.raw_type_name.clone(),
                reason: UnresolvedRefReason::UnsupportedBuildConfig {
                    detail: "kotlin_delegated_supertype_unsupported".to_string(),
                },
            })?;
            continue;
        }
        let owner_sym = ctx.symbol_by_key(&sup.owner_class_key).map(|x| x.1);
        let owner_iface = owner_sym.is_some_and(|s| s.is_interface);

        match resolve_type_ref(ext, &sup.raw_type_name, ctx) {
            Ok((t_ext, t_sym)) => {
                if t_ext.rel_path != ext.rel_path {
                    file_deps.record(&[&t_ext.rel_path])?;
                }
                if !t_sym.is_interface && t_sym.modality == KotlinModality::Final {
                    unresolved.try_push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(sup.owner_class_key.clone()),
                        line: sup.line,
                        kind: UnresolvedRefKind::Inheritance,
                        raw_target: sup.raw_type_name.clone(),
                        reason: UnresolvedRefReason::UnsupportedBuildConfig {
                            detail: "kotlin_final_superclass_blocker".to_string(),
                        },
                    })?;
                    continue;
                }
                if !t_sym.is_interface
                    && t_sym.modality == KotlinModality::Sealed
                    && t_ext.rel_path != ext.rel_path
                {
                    unresolved.try_push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(sup.owner_class_key.clone()),
                        line: sup.line,
                        kind: UnresolvedRefKind::Inheritance,
                        raw_target: sup.raw_type_name.clone(),
                        reason: UnresolvedRefReason::UnsupportedBuildConfig {
                            detail: "sealed_inheritance_unproven_module".to_string(),
                        },
                    })?;
                    continue;
                }
                if t_sym.visibility == KotlinVisibility::Internal && t_ext.rel_path != ext.rel_path
                {
                    unresolved.try_push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(sup.owner_class_key.clone()),
                        line: sup.line,
                        kind: UnresolvedRefKind::Inheritance,
                        raw_target: sup.raw_type_name.clone(),
                        reason: UnresolvedRefReason::UnsupportedBuildConfig {
                            detail: "internal_visibility_unproven_module".to_string(),
                        },
                    })?;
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
                )?;

                if sup.has_ctor_args && !t_sym.is_interface {
                    if let Some(ref owner_ctor) = sup.owner_ctor_key {
                        let ctors = find_constructors(t_sym, ctx);
                        match resolve_overload(ext, &ctors, &sup.ctor_args, ctx)?.result {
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
                                )?;
                            }
                            Err(reason) => {
                                unresolved.try_push(UnresolvedReference {
                                    file: ext.rel_path.clone(),
                                    enclosing_symbol: Some(owner_ctor.clone()),
                                    line: sup.line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: sup.raw_type_name.clone(),
                                    reason,
                                })?;
                            }
                        }
                    }
                }
            }
            Err(reason) => {
                let package_separator = if ext.package_name.is_empty() { "" } else { "." };
                waiter_keys.record(&["kt:fqn:", &ext.package_name, package_separator, &sup.simple_name])?;
                unresolved.try_push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(sup.owner_class_key.clone()),
                    line: sup.line,
                    kind: UnresolvedRefKind::Inheritance,
                    raw_target: sup.raw_type_name.clone(),
                    reason,
                })?;
            }
        }
    }
    Ok(())
}

fn resolve_ctor_delegations(
    ext: &KotlinFileExtraction,
    ctx: &WorkspaceIndex<'_>,
    edges: &mut ResolverVec<PartitionEdge>,
    unresolved: &mut ResolverVec<UnresolvedReference>,
    file_deps: &mut DependencyKeySet,

) -> Result<(), ResourceBudgetError> {
    for deleg in &ext.ctor_delegations {

        let target_class_opt = if deleg.is_this {
            ctx.symbol_by_key(&deleg.owner_class_key)
        } else {
            ctx.direct_bases(&deleg.owner_class_key)
                .filter_map(|base| ctx.symbol_by_key(base))
                .find(|(_, symbol)| !symbol.is_interface)
        };
        let Some((t_ext, t_cls)) = target_class_opt else {
            unresolved.try_push(UnresolvedReference {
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
            })?;
            continue;
        };
        if t_ext.rel_path != ext.rel_path {
            file_deps.record(&[&t_ext.rel_path])?;
        }
        let ctors = find_constructors(t_cls, ctx);
        match resolve_overload(ext, &ctors, &deleg.args, ctx)?.result {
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
                )?;
            }
            Err(reason) => {
                unresolved.try_push(UnresolvedReference {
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
                })?;
            }
        }
    }
    Ok(())
}

fn resolve_call_sites(
    ext: &KotlinFileExtraction,
    ctx: &WorkspaceIndex<'_>,
    edges: &mut ResolverVec<PartitionEdge>,
    unresolved: &mut ResolverVec<UnresolvedReference>,
    file_deps: &mut DependencyKeySet,
    waiter_keys: &mut DependencyKeySet,

) -> Result<(), ResourceBudgetError> {
    for cs in &ext.call_sites {

        match &cs.form {
            KotlinCallForm::Dynamic {
                raw_target,
                is_receiver_dynamic,
            } => {
                unresolved.try_push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: raw_target.clone(),
                    reason: if *is_receiver_dynamic {
                        UnresolvedRefReason::DynamicReceiver
                    } else {
                        UnresolvedRefReason::DynamicCallee
                    },
                })?;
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
                )?;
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
                )?;
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn resolve_direct_call(
    ext: &KotlinFileExtraction,
    cs: &KotlinCallSite,
    callee_name: &str,
    has_type_args: bool,
    ctx: &WorkspaceIndex<'_>,
    edges: &mut ResolverVec<PartitionEdge>,
    unresolved: &mut ResolverVec<UnresolvedReference>,
    file_deps: &mut DependencyKeySet,
    waiter_keys: &mut DependencyKeySet,
) -> Result<(), ResourceBudgetError> {
    // 1. Local lexical shadow (KT-C05b, KT-C05c, KT-C05e)
    if cs.local_shadow.is_some() {
        unresolved.try_push(UnresolvedReference {
            file: ext.rel_path.clone(),
            enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
            line: cs.line,
            kind: UnresolvedRefKind::Call,
            raw_target: callee_name.to_string(),
            reason: UnresolvedRefReason::DynamicCallee,
        })?;
        return Ok(());
    }

    // 2. Smart-cast P1-P4 check on any non-final or nullable arg before overload resolution
    if let Some(sc_err) = check_args_smart_cast(ext, &cs.args, ctx) {
        unresolved.try_push(UnresolvedReference {
            file: ext.rel_path.clone(),
            enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
            line: cs.line,
            kind: UnresolvedRefKind::Call,
            raw_target: callee_name.to_string(),
            reason: sc_err,
        })?;
        return Ok(());
    }

    // 3. C4a: Enclosing class/object/interface self-method lookup
    if let Some(ref cls_key) = cs.enclosing_class_key {
        let own_methods: Vec<_> = ctx
            .members_of(cls_key.as_ref())
            .into_iter()
            .filter(|(_, s)| s.kind == "method" && s.name == callee_name)
            .collect();
        if !own_methods.is_empty() {
            if cs.enclosing_is_interface {
                unresolved.try_push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: callee_name.to_string(),
                    reason: UnresolvedRefReason::DynamicReceiver,
                })?;
                return Ok(());
            }
            match resolve_overload(ext, &own_methods, &cs.args, ctx)?.result {
                Ok((_, m_sym)) => {
                    if m_sym.modality == KotlinModality::Final
                        || m_sym.visibility == KotlinVisibility::Private
                    {
                        emit_kt_edge_checking_ordinal(
                            cs.enclosing_symbol.to_string(),
                            m_sym,
                            RelationKind::Calls,
                            EdgeProvenanceKind::SelfDirectMethodCall,
                            &ext.rel_path,
                            cs.line,
                            UnresolvedRefKind::Call,
                            callee_name.to_string(),
                            edges,
                            unresolved,
                        )?;
                    } else {
                        unresolved.try_push(UnresolvedReference {
                            file: ext.rel_path.clone(),
                            enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                            line: cs.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: callee_name.to_string(),
                            reason: UnresolvedRefReason::DynamicReceiver,
                        })?;
                    }
                    return Ok(());
                }
                Err(reason) => {
                    unresolved.try_push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: callee_name.to_string(),
                        reason,
                    })?;
                    return Ok(());
                }
            }
        }
        // Implicit companion receiver check (KT-C08c)
        if !cs.enclosing_is_companion {
            if let Some(comp_key) = ctx.companion_by_class.get(cls_key.as_ref()) {
                let comp_has = ctx
                    .members_of(comp_key)
                    .into_iter()
                    .any(|(_, s)| s.kind == "method" && s.name == callee_name);
                if comp_has {
                    unresolved.try_push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: callee_name.to_string(),
                        reason: UnresolvedRefReason::UnsupportedBuildConfig {
                            detail: "kotlin_implicit_companion_receiver_deferred".to_string(),
                        },
                    })?;
                    return Ok(());
                }
            }
        }
    }

    let Some(rk) = WorkspaceIndex::root_key(ext) else {
        return Ok(());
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
            if let Some(cands) = ctx.top_level_by_fq.qualified(&rk, fq) {
                for (c_ext, c_sym) in cands {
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
                for blocked in &l3a_blocked_files {
                    file_deps.record(&[blocked])?;
                }
                for fq in &matching_imports {
                    waiter_keys.record(&["kt:fqn:", &fq])?;
                    waiter_keys.record(&["kt:pkg:", &fq])?;
                }
                unresolved.try_push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: callee_name.to_string(),
                    reason: blk,
                })?;
                return Ok(());
            }
        }

        if !l3a_fns.is_empty() && !l3a_classes.is_empty() {
            unresolved.try_push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target: callee_name.to_string(),
                reason: UnresolvedRefReason::UnsupportedBuildConfig {
                    detail: "kotlin_ctor_function_collision_blocker".to_string(),
                },
            })?;
            return Ok(());
        }

        if !l3a_fns.is_empty() {
            match resolve_overload(ext, &l3a_fns, &cs.args, ctx)?.result {
                Ok((t_ext, t_sym)) => {
                    if t_ext.rel_path != ext.rel_path {
                        file_deps.record(&[&t_ext.rel_path])?;
                    }
                    emit_kt_edge_checking_ordinal(
                        cs.enclosing_symbol.to_string(),
                        t_sym,
                        RelationKind::Calls,
                        EdgeProvenanceKind::ImportedDirectCall,
                        &ext.rel_path,
                        cs.line,
                        UnresolvedRefKind::Call,
                        callee_name.to_string(),
                        edges,
                        unresolved,
                    )?;
                    return Ok(());
                }
                Err(
                    UnresolvedRefReason::SymbolNotFoundInModule
                    | UnresolvedRefReason::DynamicCallee,
                ) => {
                    // Inapplicable L3a overload falls through to L3b (KT-C03b)
                }
                Err(reason) => {
                    unresolved.try_push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: callee_name.to_string(),
                        reason,
                    })?;
                    return Ok(());
                }
            }
        } else if !l3a_classes.is_empty() {
            if has_type_args && l3a_classes.iter().any(|(_, c)| !c.type_params.is_empty()) {
                return Ok(());
            }
            let ctors: Vec<_> = l3a_classes
                .iter()
                .flat_map(|(_, cls)| find_constructors(cls, ctx))
                .collect();
            if ctors.is_empty() {
                unresolved.try_push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: callee_name.to_string(),
                    reason: UnresolvedRefReason::SymbolNotFoundInModule,
                })?;
                return Ok(());
            }
            match resolve_overload(ext, &ctors, &cs.args, ctx)?.result {
                Ok((t_ext, t_sym)) => {
                    if t_ext.rel_path != ext.rel_path {
                        file_deps.record(&[&t_ext.rel_path])?;
                    }
                    emit_kt_edge_checking_ordinal(
                        cs.enclosing_symbol.to_string(),
                        t_sym,
                        RelationKind::Calls,
                        EdgeProvenanceKind::ImportedDirectCall,
                        &ext.rel_path,
                        cs.line,
                        UnresolvedRefKind::Call,
                        callee_name.to_string(),
                        edges,
                        unresolved,
                    )?;
                }
                Err(reason) => {
                    unresolved.try_push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: callee_name.to_string(),
                        reason,
                    })?;
                }
            }
            return Ok(());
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
                unresolved.try_push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: callee_name.to_string(),
                    reason: UnresolvedRefReason::UnsupportedBuildConfig {
                        detail: detail.to_string(),
                    },
                })?;
                return Ok(());
            }
            // Unresolved explicit import blocks fallthrough to same-package peer (KT-C04d)
            for fq in &matching_imports {
                waiter_keys.record(&["kt:fqn:", &fq])?;
            }
            unresolved.try_push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target: callee_name.to_string(),
                reason: UnresolvedRefReason::ExternalOrMissingModule,
            })?;
            return Ok(());
        }
    }

    // 5. Tower L3b: Same-file + same-package same-root peers
    let mut l3b_fns = Vec::new();
    let mut l3b_classes = Vec::new();
    let mut l3b_internal_blocked = false;
    if let Some(cands) = ctx
        .top_level_by_pkg_name
        .package(&rk, &ext.package_name, callee_name)
    {
        for (c_ext, c_sym) in cands {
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
        unresolved.try_push(UnresolvedReference {
            file: ext.rel_path.clone(),
            enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
            line: cs.line,
            kind: UnresolvedRefKind::Call,
            raw_target: callee_name.to_string(),
            reason: UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "kotlin_ctor_function_collision_blocker".to_string(),
            },
        })?;
        return Ok(());
    }

    if !l3b_fns.is_empty() {
        match resolve_overload(ext, &l3b_fns, &cs.args, ctx)?.result {
            Ok((t_ext, t_sym)) => {
                if t_ext.rel_path != ext.rel_path {
                    file_deps.record(&[&t_ext.rel_path])?;
                }
                emit_kt_edge_checking_ordinal(
                    cs.enclosing_symbol.to_string(),
                    t_sym,
                    RelationKind::Calls,
                    EdgeProvenanceKind::LexicalDirectCall,
                    &ext.rel_path,
                    cs.line,
                    UnresolvedRefKind::Call,
                    callee_name.to_string(),
                    edges,
                    unresolved,
                )?;
                return Ok(());
            }
            Err(reason) => {
                for &(c_ext, _) in &l3b_fns {
                    if c_ext.rel_path != ext.rel_path {
                        file_deps.record(&[&c_ext.rel_path])?;
                    }
                }
                let fq = fq_join(&ext.package_name, callee_name);
                waiter_keys.record(&["kt:pkg:", &fq])?;
                if !ext.package_name.is_empty() {
                    waiter_keys.record(&["kt:pkg:", &ext.package_name])?;
                }
                unresolved.try_push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: callee_name.to_string(),
                    reason,
                })?;
                return Ok(());
            }
        }
    }

    if !l3b_classes.is_empty() {
        if has_type_args && l3b_classes.iter().any(|(_, c)| !c.type_params.is_empty()) {
            return Ok(());
        }
        let ctors: Vec<_> = l3b_classes
            .iter()
            .flat_map(|(_, cls)| find_constructors(cls, ctx))
            .collect();
        if ctors.is_empty() {
            unresolved.try_push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target: callee_name.to_string(),
                reason: UnresolvedRefReason::SymbolNotFoundInModule,
            })?;
            return Ok(());
        }
        match resolve_overload(ext, &ctors, &cs.args, ctx)?.result {
            Ok((t_ext, t_sym)) => {
                if t_ext.rel_path != ext.rel_path {
                    file_deps.record(&[&t_ext.rel_path])?;
                }
                emit_kt_edge_checking_ordinal(
                    cs.enclosing_symbol.to_string(),
                    t_sym,
                    RelationKind::Calls,
                    EdgeProvenanceKind::LexicalDirectCall,
                    &ext.rel_path,
                    cs.line,
                    UnresolvedRefKind::Call,
                    callee_name.to_string(),
                    edges,
                    unresolved,
                )?;
            }
            Err(reason) => {
                for &(c_ext, _) in &ctors {
                    if c_ext.rel_path != ext.rel_path {
                        file_deps.record(&[&c_ext.rel_path])?;
                    }
                }
                let fq = fq_join(&ext.package_name, callee_name);
                waiter_keys.record(&["kt:pkg:", &fq])?;
                if !ext.package_name.is_empty() {
                    waiter_keys.record(&["kt:pkg:", &ext.package_name])?;
                }
                unresolved.try_push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: callee_name.to_string(),
                    reason,
                })?;
            }
        }
        return Ok(());
    }

    if l3b_internal_blocked {
        unresolved.try_push(UnresolvedReference {
            file: ext.rel_path.clone(),
            enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
            line: cs.line,
            kind: UnresolvedRefKind::Call,
            raw_target: callee_name.to_string(),
            reason: UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "internal_visibility_unproven_module".to_string(),
            },
        })?;
        return Ok(());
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
                waiter_keys.record(&["kt:pkg:", &wpkg])?;
                waiter_keys.record(&["kt:pkg:", wpkg, ".", callee_name])?;
                continue;
            }
            if let Some(cands) =
                ctx.top_level_by_pkg_name
                    .package(&rk, wpkg, callee_name)
            {
                for (c_ext, c_sym) in cands {
                    if c_sym.kind == "function" && is_accessible(ext, c_ext, c_sym) {
                        l3c_fns.push((c_ext, c_sym));
                    }
                }
            }
        }
        if unknown_wildcard {
            unresolved.try_push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target: callee_name.to_string(),
                reason: UnresolvedRefReason::WildcardSourceUnavailable,
            })?;
            return Ok(());
        }
        if !l3c_fns.is_empty() {
            match resolve_overload(ext, &l3c_fns, &cs.args, ctx)?.result {
                Ok((t_ext, t_sym)) => {
                    if t_ext.rel_path != ext.rel_path {
                        file_deps.record(&[&t_ext.rel_path])?;
                    }
                    edges.try_push(PartitionEdge::new(
                        cs.enclosing_symbol.to_string(),
                        t_sym.key.clone(),
                        RelationKind::Calls,
                                                EdgeProvenanceKind::WildcardImportResolution,
                        ext.rel_path.clone(),
                        cs.line,                    Vec::new(),
                ))?;
                    return Ok(());
                }
                Err(reason) => {
                    for &(c_ext, _) in &l3c_fns {
                        if c_ext.rel_path != ext.rel_path {
                            file_deps.record(&[&c_ext.rel_path])?;
                        }
                    }
                    for wpkg in &wildcards {
                        waiter_keys.record(&["kt:pkg:", &wpkg])?;
                        waiter_keys.record(&["kt:pkg:", wpkg, ".", callee_name])?;
                    }
                    unresolved.try_push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: callee_name.to_string(),
                        reason,
                    })?;
                    return Ok(());
                }
            }
        }
    }

    // 7. Check cross-source-root boundary within the same module (KT-C02d).
    if ctx.source_sets_by_module_name.get(&(rk.module_prefix.as_str(), callee_name))
        .is_some_and(|sets| sets.len() > usize::from(sets.contains(rk.source_set.as_str())))
    {
        unresolved.try_push(UnresolvedReference {
            file: ext.rel_path.clone(),
            enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
            line: cs.line,
            kind: UnresolvedRefKind::Call,
            raw_target: callee_name.to_string(),
            reason: UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "cross_source_root_blocked".to_string(),
            },
        })?;
        return Ok(());
    }

    let fq = fq_join(&ext.package_name, callee_name);
    waiter_keys.record(&["kt:fqn:", &fq])?;
    waiter_keys.record(&["kt:pkg:", &fq])?;
    if !ext.package_name.is_empty() {
        waiter_keys.record(&["kt:pkg:", &ext.package_name])?;
    }
    unresolved.try_push(UnresolvedReference {
        file: ext.rel_path.clone(),
        enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
        line: cs.line,
        kind: UnresolvedRefKind::Call,
        raw_target: callee_name.to_string(),
        reason: UnresolvedRefReason::ExternalOrMissingModule,
    })?;
    Ok(())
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
    edges: &mut ResolverVec<PartitionEdge>,
    unresolved: &mut ResolverVec<UnresolvedReference>,
    file_deps: &mut DependencyKeySet,
    waiter_keys: &mut DependencyKeySet,
) -> Result<(), ResourceBudgetError> {
    let raw_target = if is_safe_call {
        format!("{receiver_expr}?.{callee_name}")
    } else {
        format!("{receiver_expr}.{callee_name}")
    };

    if is_safe_call {
        unresolved.try_push(UnresolvedReference {
            file: ext.rel_path.clone(),
            enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
            line: cs.line,
            kind: UnresolvedRefKind::Call,
            raw_target,
            reason: UnresolvedRefReason::DynamicReceiver,
        })?;
        return Ok(());
    }

    // 1. C4a: `this.m(...)`
    if receiver_is_this {
        let Some(ref cls_key) = cs.enclosing_class_key else {
            unresolved.try_push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target,
                reason: UnresolvedRefReason::DynamicReceiver,
            })?;
            return Ok(());
        };
        if cs.enclosing_is_interface {
            unresolved.try_push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target,
                reason: UnresolvedRefReason::DynamicReceiver,
            })?;
            return Ok(());
        }
        let own: Vec<_> = ctx
            .members_of(cls_key.as_ref())
            .into_iter()
            .filter(|(_, s)| s.kind == "method" && s.name == callee_name)
            .collect();
        match resolve_overload(ext, &own, &cs.args, ctx)?.result {
            Ok((_, m_sym))
                if m_sym.modality == KotlinModality::Final
                    || m_sym.visibility == KotlinVisibility::Private =>
            {
                emit_kt_edge_checking_ordinal(
                    cs.enclosing_symbol.to_string(),
                    m_sym,
                    RelationKind::Calls,
                    EdgeProvenanceKind::SelfDirectMethodCall,
                    &ext.rel_path,
                    cs.line,
                    UnresolvedRefKind::Call,
                    raw_target,
                    edges,
                    unresolved,
                )?;
            }
            _ => {
                unresolved.try_push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target,
                    reason: UnresolvedRefReason::DynamicReceiver,
                })?;
            }
        }
        return Ok(());
    }

    // 2. C4b: `super.m(...)` / `super<T>.m(...)`
    if receiver_is_super {
        if super_qualifier.is_some() {
            unresolved.try_push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target,
                reason: UnresolvedRefReason::UnsupportedBuildConfig {
                    detail: "kotlin_qualified_super_deferred".to_string(),
                },
            })?;
            return Ok(());
        }
        let Some(ref cls_key) = cs.enclosing_class_key else {
            unresolved.try_push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target,
                reason: UnresolvedRefReason::UnboundName,
            })?;
            return Ok(());
        };
        let bases = ctx.direct_bases(cls_key.as_ref());
        let multiple_bases = bases.clone().take(2).count() > 1;
        let mut super_cands = Vec::new();
        for bk in bases {
            for (m_ext, m_sym) in ctx.members_of(bk) {
                if m_sym.kind == "method"
                    && m_sym.name == callee_name
                    && m_sym.modality != KotlinModality::Abstract
                {
                    super_cands.push((m_ext, m_sym));
                }
            }
        }
        if multiple_bases && super_cands.len() > 1 {
            let mut keys: Vec<String> = super_cands.iter().map(|(_, s)| s.key.clone()).collect();
            keys.sort();
            keys.dedup();
            if keys.len() > 1 {
                unresolved.try_push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target,
                    reason: UnresolvedRefReason::AmbiguousTarget { candidates: keys },
                })?;
                return Ok(());
            }
        }
        match resolve_overload(ext, &super_cands, &cs.args, ctx)?.result {
            Ok((m_ext, m_sym)) => {
                if m_ext.rel_path != ext.rel_path {
                    file_deps.record(&[&m_ext.rel_path])?;
                }
                edges.try_push(PartitionEdge::new(
                    cs.enclosing_symbol.to_string(),
                    m_sym.key.clone(),
                    RelationKind::Calls,
                                        EdgeProvenanceKind::SuperMethodDispatch,
                    ext.rel_path.clone(),
                    cs.line,                    Vec::new(),
                ))?;
            }
            Err(reason) => {
                unresolved.try_push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target,
                    reason,
                })?;
            }
        }
        return Ok(());
    }

    // 3. C6: Typed local/parameter receiver (KT-C10a, KT-C10c, KT-C10e, KT-C09d, M7)
    if let Some(rb) = receiver_binding {
        if rb.nullable {
            unresolved.try_push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target,
                reason: UnresolvedRefReason::DynamicReceiver,
            })?;
            return Ok(());
        }
        match resolve_type_ref(ext, &rb.base_type, ctx) {
            Ok((_t_ext, t_cls)) => {
                if ctx.has_delegated_base(&t_cls.key) {
                    unresolved.try_push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target,
                        reason: UnresolvedRefReason::DynamicReceiver,
                    })?;
                    return Ok(());
                }
                if t_cls.is_data && callee_name == "copy" {
                    unresolved.try_push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target,
                        reason: UnresolvedRefReason::DynamicCallee,
                    })?;
                    return Ok(());
                }
                let members: Vec<_> = ctx
                    .members_of(&t_cls.key)
                    .into_iter()
                    .filter(|(_, s)| s.kind == "method" && s.name == callee_name)
                    .collect();
                if members.is_empty() {
                    unresolved.try_push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target,
                        reason: UnresolvedRefReason::SymbolNotFoundInModule,
                    })?;
                    return Ok(());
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
                    unresolved.try_push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target,
                        reason: UnresolvedRefReason::SymbolNotFoundInModule,
                    })?;
                    return Ok(());
                }
                match resolve_overload(ext, &visible, &cs.args, ctx)?.result {
                    Ok((m_ext, m_sym)) => {
                        if m_sym.modality != KotlinModality::Final {
                            unresolved.try_push(UnresolvedReference {
                                file: ext.rel_path.clone(),
                                enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                                line: cs.line,
                                kind: UnresolvedRefKind::Call,
                                raw_target,
                                reason: UnresolvedRefReason::DynamicReceiver,
                            })?;
                            return Ok(());
                        }
                        if m_ext.rel_path != ext.rel_path {
                            file_deps.record(&[&m_ext.rel_path])?;
                        }
                        edges.try_push(PartitionEdge::new(
                            cs.enclosing_symbol.to_string(),
                            m_sym.key.clone(),
                            RelationKind::Calls,
                            EdgeProvenanceKind::TypeAnnotationMethodDispatch,
                            ext.rel_path.clone(),
                            cs.line,
                            Vec::new(),
                        ))?;
                    }
                    Err(reason) => {
                        unresolved.try_push(UnresolvedReference {
                            file: ext.rel_path.clone(),
                            enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                            line: cs.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target,
                            reason,
                        })?;
                    }
                }
                return Ok(());
            }
            Err(
                reason @ (UnresolvedRefReason::AmbiguousTarget { .. }
                | UnresolvedRefReason::WildcardSourceUnavailable
                | UnresolvedRefReason::SymbolNotFoundInModule),
            ) => {
                unresolved.try_push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target,
                    reason,
                })?;
                return Ok(());
            }
            Err(_) => {
                if cs.receiver_shadow.is_some() {
                    unresolved.try_push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target,
                        reason: UnresolvedRefReason::DynamicReceiver,
                    })?;
                    return Ok(());
                }
            }
        }
    }

    // If local non-typed variable shadows receiver (KT-C05d `val tools = 1; tools.work(1)`)
    if cs.receiver_shadow.is_some() {
        unresolved.try_push(UnresolvedReference {
            file: ext.rel_path.clone(),
            enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
            line: cs.line,
            kind: UnresolvedRefKind::Call,
            raw_target,
            reason: UnresolvedRefReason::DynamicReceiver,
        })?;
        return Ok(());
    }

    // 4. C3: Explicit Object or Companion Object call (`Util.run(1)`, `Cls.make(1)`, `E.values()`)
    match resolve_type_ref(ext, receiver_expr, ctx) {
        Ok((t_ext, t_sym)) => {
            if t_sym.is_enum && callee_name == "values" {
                unresolved.try_push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target,
                    reason: UnresolvedRefReason::DynamicCallee,
                })?;
                return Ok(());
            }
            if t_sym.visibility == KotlinVisibility::Private && t_ext.rel_path != ext.rel_path {
                unresolved.try_push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target,
                    reason: UnresolvedRefReason::SymbolNotFoundInModule,
                })?;
                return Ok(());
            }
            if ctx.has_unresolved_base(&t_sym.key) {
                unresolved.try_push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target,
                    reason: UnresolvedRefReason::DynamicReceiver,
                })?;
                return Ok(());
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
                    unresolved.try_push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target,
                        reason: UnresolvedRefReason::SymbolNotFoundInModule,
                    })?;
                    return Ok(());
                }
                match resolve_overload(ext, &visible, &cs.args, ctx)?.result {
                    Ok((m_ext, m_sym)) => {
                        if m_ext.rel_path != ext.rel_path {
                            file_deps.record(&[&m_ext.rel_path])?;
                        }
                        edges.try_push(PartitionEdge::new(
                            cs.enclosing_symbol.to_string(),
                            m_sym.key.clone(),
                            RelationKind::Calls,
                            EdgeProvenanceKind::ModuleQualifiedCall,
                            ext.rel_path.clone(),
                            cs.line,
                            Vec::new(),
                        ))?;
                    }
                    Err(reason) => {
                        unresolved.try_push(UnresolvedReference {
                            file: ext.rel_path.clone(),
                            enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                            line: cs.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target,
                            reason,
                        })?;
                    }
                }
                return Ok(());
            }
            unresolved.try_push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target,
                reason: UnresolvedRefReason::SymbolNotFoundInModule,
            })?;
            return Ok(());
        }
        Err(
            reason @ (UnresolvedRefReason::AmbiguousTarget { .. }
            | UnresolvedRefReason::WildcardSourceUnavailable
            | UnresolvedRefReason::SymbolNotFoundInModule),
        ) => {
            unresolved.try_push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target,
                reason,
            })?;
            return Ok(());
        }
        Err(_) => {}
    }

    // 5. C2: Package-qualified top-level call (`tools.work(1)`, KT-C04e)
    if let Some(rk) = WorkspaceIndex::root_key(ext) {
        let fq = format!("{receiver_expr}.{callee_name}");
        if let Some(cands) = ctx.top_level_by_fq.qualified(&rk, &fq) {
            let fns: Vec<_> = cands
                .filter(|(c_ext, c_sym)| {
                    c_sym.kind == "function" && is_accessible(ext, c_ext, c_sym)
                })
                .collect();
            if !fns.is_empty() {
                match resolve_overload(ext, &fns, &cs.args, ctx)?.result {
                    Ok((t_ext, t_sym)) => {
                        if t_ext.rel_path != ext.rel_path {
                            file_deps.record(&[&t_ext.rel_path])?;
                        }
                        edges.try_push(PartitionEdge::new(
                            cs.enclosing_symbol.to_string(),
                            t_sym.key.clone(),
                            RelationKind::Calls,
                                                        EdgeProvenanceKind::ModuleQualifiedCall,
                            ext.rel_path.clone(),
                            cs.line,                    Vec::new(),
                ))?;
                        return Ok(());
                    }
                    Err(reason) => {
                        unresolved.try_push(UnresolvedReference {
                            file: ext.rel_path.clone(),
                            enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
                            line: cs.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target,
                            reason,
                        })?;
                        return Ok(());
                    }
                }
            }
        }
        waiter_keys.record(&["kt:fqn:", &fq])?;
    }

    unresolved.try_push(UnresolvedReference {
        file: ext.rel_path.clone(),
        enclosing_symbol: Some(cs.enclosing_symbol.to_string()),
        line: cs.line,
        kind: UnresolvedRefKind::Call,
        raw_target,
        reason: UnresolvedRefReason::ExternalOrMissingModule,
    })?;
    Ok(())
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
    for bk in ctx.direct_bases(&cls.key) {
        for (_, bm) in ctx.members_of(bk) {
            if bm.kind == "method" && bm.name == member.name && bm.full_sig == member.full_sig
            {
                return effective_member_visibility(
                    ctx.symbol_by_key(bk).map(|x| x.1).unwrap_or(cls),
                    bm,
                    ctx,
                );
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
    edges: &mut ResolverVec<PartitionEdge>,
    unresolved: &mut ResolverVec<UnresolvedReference>,
) -> Result<(), ResourceBudgetError> {
    if prov.expected_confidence() == Confidence::Extracted
        && dst_sym.identity_stability == IrIdentityStability::SnapshotOrdinalOnly
    {
        unresolved.try_push(UnresolvedReference {
            file: site_file.to_string(),
            enclosing_symbol: Some(src),
            line: site_line,
            kind: unref_kind,
            raw_target,
            reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                candidates: vec![dst_sym.key.clone()],
            },
        })?;
    } else {
        edges.try_push(PartitionEdge::new(
            src,
            dst_sym.key.clone(),
            rel,
            prov,
            site_file.to_string(),
            site_line,
            Vec::new(),
        ))?;
    }
    Ok(())
}

struct KotlinOverloadResult<'a> {
    result: Result<KotlinDecl<'a>, UnresolvedRefReason>,
    _admission: Option<crate::resource::AdmissionGuard>,
}

fn kotlin_arity_matches(symbol: &KotlinSymbol, count: usize) -> bool {
    let minimum = symbol.params.iter().filter(|param| !param.has_default).count();
    count >= minimum && count <= symbol.params.len()
}

fn resolve_overload<'a>(
    caller_ext: &KotlinFileExtraction,
    candidates: &[KotlinDecl<'a>],
    args: &[KotlinCallArg],
    ctx: &WorkspaceIndex<'a>,
) -> Result<KotlinOverloadResult<'a>, ResourceBudgetError> {
    let admission = ctx.query_governor.as_ref().filter(|_| !candidates.is_empty())
        .map(|governor| {
            use crate::partition_driver::{add_work, admit_working_set};
            use std::mem::size_of;
            const RESOURCE: &str = "kotlin-overload-query";
            let mut arity = 0;
            let mut candidate_bytes = 0;
            for (_, symbol) in candidates.iter().filter(|(_, symbol)| kotlin_arity_matches(symbol, args.len())) {
                arity = add_work(arity, 1, RESOURCE)?;
                candidate_bytes = add_work(candidate_bytes, symbol.key.len(), RESOURCE)?;
            }
            let root = match &caller_ext.source_root {
                KotlinSourceRoot::Clean { module_prefix, source_set } => add_work(module_prefix.len(), source_set.len(), RESOURCE)?,
                _ => 0,
            };
            type Ranked<'a> = (&'a KotlinFileExtraction, &'a KotlinSymbol, Vec<u8>);
            // The arity and maximal lists, applicable rows, ranks and one
            // diagnostic can coexist. Capacity includes ordinary vector growth
            // and the stable sort's temporary key slots.
            admit_working_set(&mut governor.clone(), RESOURCE, &[
                (1, root), (arity, args.len()),
                (arity, 8 * size_of::<KotlinDecl<'_>>() + 4 * size_of::<Ranked<'_>>() + 4 * size_of::<String>()),
                (1, candidate_bytes), (1, "kotlin_ilt_short_over_byte_specificity_deferred".len()),
            ])
        }).transpose()?;
    Ok(KotlinOverloadResult {
        result: evaluate_kotlin_overload(caller_ext, candidates, args, ctx),
        _admission: admission,
    })
}

fn evaluate_kotlin_overload<'a>(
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
                .package(r, &caller_ext.package_name, tname).is_some()
        })
    };

    // Check competing defaulted overloads or unsupported Number/Any overloads
    let arity_cands: Vec<_> = cands.iter().copied()
        .filter(|(_, symbol)| kotlin_arity_matches(symbol, args.len()))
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
            if base_type.as_ref() == param.base_type {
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

fn visible_kotlin_type<'a>(
    ext: &KotlinFileExtraction,
    candidates: impl Iterator<Item = KotlinDecl<'a>>,
    include_keys: bool,
) -> Result<KotlinDecl<'a>, UnresolvedRefReason> {
    let mut accessible = candidates.filter(|(file, symbol)| is_accessible(ext, file, symbol));
    let first = accessible.next().ok_or(UnresolvedRefReason::SymbolNotFoundInModule)?;
    let Some(second) = accessible.next() else { return Ok(first) };
    let candidates = if include_keys {
        [first, second].into_iter().chain(accessible).map(|(_, symbol)| symbol.key.clone()).collect()
    } else {
        Vec::new()
    };
    Err(UnresolvedRefReason::AmbiguousTarget { candidates })
}

fn resolve_type_ref<'a>(
    ext: &KotlinFileExtraction,
    raw_type: &str,
    ctx: &WorkspaceIndex<'a>,
) -> Result<KotlinDecl<'a>, UnresolvedRefReason> {
    resolve_type_ref_with_diagnostics(ext, raw_type, ctx, true)
}

fn resolve_type_ref_with_diagnostics<'a>(
    ext: &KotlinFileExtraction,
    raw_type: &str,
    ctx: &WorkspaceIndex<'a>,
    include_keys: bool,
) -> Result<KotlinDecl<'a>, UnresolvedRefReason> {
    let Some(rk) = WorkspaceIndex::root_key(ext) else {
        return Err(UnresolvedRefReason::ExternalOrMissingModule);
    };

    if raw_type.contains('.') {
        if let Some(candidates) = ctx.types_by_fq.qualified(&rk, raw_type) {
            return visible_kotlin_type(ext, candidates, include_keys);
        }
    }

    // An explicit import blocks lower tiers even when its target is absent.
    for imp in &ext.imports {
        if let KotlinImportKind::Explicit { fq_path, alias } = &imp.kind {
            let local_name = alias.as_deref().unwrap_or_else(|| fq_path.rsplit('.').next().unwrap_or(fq_path));
            if local_name == raw_type {
                return match ctx.types_by_fq.qualified(&rk, fq_path) {
                    Some(candidates) => visible_kotlin_type(ext, candidates, include_keys),
                    None => Err(UnresolvedRefReason::ExternalOrMissingModule),
                };
            }
        }
    }

    if let Some(candidates) = ctx.types_by_pkg_name.package(&rk, &ext.package_name, raw_type) {
        return visible_kotlin_type(ext, candidates, include_keys);
    }

    let mut first: Option<KotlinDecl<'a>> = None;
    let mut ambiguous = false;
    let mut hits: Vec<KotlinDecl<'a>> = Vec::new();
    let mut unknown_wildcard = false;
    for import in &ext.imports {
        if let KotlinImportKind::Wildcard { package_prefix } = &import.kind {
            if !ctx.known_packages.get(&rk).is_some_and(|packages| packages.contains(package_prefix)) {
                unknown_wildcard = true;
                continue;
            }
            if let Some(candidates) = ctx.types_by_pkg_name.package(&rk, package_prefix, raw_type) {
                for (file, symbol) in candidates.filter(|(file, symbol)| is_accessible(ext, file, symbol)) {
                    if let Some((_, first_symbol)) = first {
                        ambiguous |= first_symbol.key != symbol.key;
                    } else {
                        first = Some((file, symbol));
                    }
                    if include_keys && !hits.iter().any(|(_, existing)| existing.key == symbol.key) {
                        hits.push((file, symbol));
                    }
                }
            }
        }
    }
    if unknown_wildcard {
        return Err(UnresolvedRefReason::WildcardSourceUnavailable);
    }
    if ambiguous {
        return Err(UnresolvedRefReason::AmbiguousTarget {
            candidates: hits.iter().map(|(_, symbol)| symbol.key.clone()).collect(),
        });
    }
    first.ok_or(UnresolvedRefReason::ExternalOrMissingModule)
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

struct KotlinInvalidatedWaiters {
    packages: BTreeSet<String>,
    names: BTreeSet<String>,
    taint: BTreeSet<String>,
}

impl KotlinInvalidatedWaiters {
    fn contains(&self, waiter_key: &str) -> bool {
        let pkg_match = waiter_key.strip_prefix("kt:pkg:").is_some_and(|tok| {
            self.packages.contains(tok) || self.names.contains(tok)
        });
        let fqn_match = waiter_key.strip_prefix("kt:fqn:").is_some_and(|fqn| {
            self.names.contains(fqn)
                || self.packages
                    .iter()
                    .any(|pkg| fqn == pkg || fqn.starts_with(&format!("{pkg}.")))
        });
        let taint_match = self.taint.contains(waiter_key);
        pkg_match || fqn_match || taint_match
    }
}

fn kotlin_invalidated_files(
    old_extractions: &dyn SummaryLookup<KotlinFileExtraction>,
    next_extractions: &dyn SummaryLookup<KotlinFileExtraction>,
    old_inv: &KotlinPhysicalInventory,
    next_inv: &KotlinPhysicalInventory,
    removed_or_changed: &BTreeSet<String>,
) -> (BTreeSet<String>, KotlinInvalidatedWaiters) {
    let mut changed_rej_roots = BTreeSet::new();
    let mut changed_java_roots = BTreeSet::new();
    let mut changed_kmp_mods = BTreeSet::new();
    let mut changed_expect_mods = BTreeSet::new();
    let mut global_expect_changed = false;

    for rej in old_inv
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
    for jp in old_inv
        .colocated_java_paths
        .symmetric_difference(&next_inv.colocated_java_paths)
    {
        if let Some(rk) = classify_java_root(jp) {
            changed_java_roots.insert(rk);
        }
    }
    for p in removed_or_changed {
        for e in [old_extractions.get(p), next_extractions.get(p)]
            .into_iter()
            .flatten()
        {
            if let KotlinSourceRoot::Kmp { module_prefix, .. } = &e.source_root {
                changed_kmp_mods.insert(module_prefix.clone());
            }
        }
        let prev_exp = old_extractions.get(p).is_some_and(|e| e.has_kmp_expect_actual);
        let next_exp = next_extractions
            .get(p)
            .is_some_and(|e| e.has_kmp_expect_actual);
        if prev_exp || next_exp {
            for e in [old_extractions.get(p), next_extractions.get(p)]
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
    for p in removed_or_changed {
        if next_extractions.get(p).is_some() {
            dirty_files.insert(p.clone());
        }
    }
    // Scoped same-package peers, taint root/module sensitivity & waiter wakeup
    let mut changed_pkg_roots: BTreeSet<(Option<RootKey>, String)> = BTreeSet::new();
    let mut changed_pkgs = BTreeSet::new();
    let mut changed_fqns = BTreeSet::new();
    for p in removed_or_changed {
        let old_opt = old_extractions.get(p);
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
    for (p, ext) in next_extractions.iter_items() {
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
    (dirty_files, KotlinInvalidatedWaiters {
        packages: changed_pkgs,
        names: changed_fqns,
        taint: changed_taint_waiters,
    })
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
    extractions: &dyn SummaryLookup<KotlinFileExtraction>,
) -> KotlinPhysicalInventory {
    let mut out = KotlinPhysicalInventory::default();
    for r in &inv.rejected_kt_paths {
        let nr = normalize_rel(r);
        if is_kotlin_candidate_path(&nr) && extractions.get(&nr).is_none() {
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
    edges: &[PartitionEdge],
    unresolved: &[UnresolvedReference],
    file_deps: &impl DependencyKeyRows,
    waiter_keys: &impl DependencyKeyRows,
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
        h.update(&(e.fields().relation as u32).to_le_bytes());
        h.update(&(e.fields().confidence as u32).to_le_bytes());
        h.update(&(e.fields().kind as u32).to_le_bytes());
        h.update(&(e.site_line).to_le_bytes());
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
    h.update(&(file_deps.keys().len() as u64).to_le_bytes());
    for dep in file_deps.keys() {
        h.update(dep.as_bytes());
        h.update(b"\0");
    }
    h.update(&(waiter_keys.keys().len() as u64).to_le_bytes());
    for wk in waiter_keys.keys() {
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

#[derive(Debug, Clone, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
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

impl IrNodeDto {
    fn compact_fields(&self) -> crate::compact_ir::CompactNodeFields<'_> {
        crate::compact_ir::CompactNodeFields {
            canonical_key: &self.canonical_key,
            module_name: &self.module_name,
            container: self.container.as_deref(),
            name: &self.name,
            qualified_name: &self.qualified_name,
            kind: &self.kind,
            start_line: self.start_line,
            end_line: self.end_line,
            identity_kind: if self.is_module {
                NodeIdentityKind::Module
            } else {
                NodeIdentityKind::Symbol
            },
            identity_stability: if self.stability != 0 {
                IrIdentityStability::SnapshotOrdinalOnly
            } else {
                IrIdentityStability::DurableCanonical
            },
            has_parse_error: self.has_parse_error,
            ast_v2_fp: self.ast_v2_fp.as_deref(),
            resolution_fp: &self.resolution_fp,
            docstring: None,
        }
    }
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

crate::ir_cache::decode_heap_struct! {
    KtParsedDto => ArchivedKtParsedDto {
        rel_path, body_fp, is_admitted, source_root_kind, source_root_mod, source_root_set, package_name,
        poisoned_header, parse_status, parse_error_count, has_wildcard_import, has_kmp_expect_actual, module_key,
        imports, symbols, supertypes, ctor_delegations, call_sites,
    };
    KtSymbolDto => ArchivedKtSymbolDto {
        key, container, name, qualified_name, kind, full_sig, sig_hash, visibility, modality, flags, type_params,
        params, return_type, spans, identity_stability, has_parse_error, fingerprint,
    };
    KtArgDto => ArchivedKtArgDto { kind, int_val_str, str_a, flag_a, is_named, smart_cast_failed };
    KtSupertypeDto => ArchivedKtSupertypeDto {
        owner_class_key, owner_ctor_key, raw_type_name, simple_name, is_delegated_by, has_ctor_args, ctor_args, line,
    };
    KtCtorDelegDto => ArchivedKtCtorDelegDto { owner_class_key, ctor_key, is_this, args, line };
    KtCallSiteDto => ArchivedKtCallSiteDto {
        enclosing_symbol, enclosing_class_key, flags, form_kind, str_a, str_b, super_qualifier, recv_binding, args,
        local_shadow, receiver_shadow, line,
    };
}

fn write_kt_header(out: &mut Vec<u8>) {
    out.extend_from_slice(KT_IR_CACHE_MAGIC);
    out.extend_from_slice(&KT_IR_CACHE_FORMAT_VER.to_le_bytes());
    out.extend_from_slice(&KOTLIN_SEMANTICS_COMPAT_VER.to_le_bytes());
    out.extend_from_slice(&KOTLIN_GRAMMAR_EPOCH.to_le_bytes());
    out.extend_from_slice(&KT_ADMISSION_POLICY_VER.to_le_bytes());
}

#[allow(dead_code)]
fn frame_kt_blob(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(KT_HEADER_LEN + payload.len());
    write_kt_header(&mut out);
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

type CacheBudget<'g> = crate::ir_cache::CacheEncodeBudget<'g>;
type CacheBudgetResult<T> = Result<T, crate::ir_cache::CompactCacheLoadError>;
use crate::ir_cache::BudgetClone;

crate::ir_cache::budget_clone_struct!(IrNodeDto {
    canonical_key, file_path, module_name, container, name, qualified_name, kind, start_line, end_line,
    is_module, stability, has_parse_error, ast_v2_fp, resolution_fp,
});

fn kt_header() -> [u8; KT_HEADER_LEN] {
    let mut out = [0u8; KT_HEADER_LEN];
    out[..8].copy_from_slice(KT_IR_CACHE_MAGIC);
    out[8..12].copy_from_slice(&KT_IR_CACHE_FORMAT_VER.to_le_bytes());
    out[12..16].copy_from_slice(&KOTLIN_SEMANTICS_COMPAT_VER.to_le_bytes());
    out[16..20].copy_from_slice(&KOTLIN_GRAMMAR_EPOCH.to_le_bytes());
    out[20..24].copy_from_slice(&KT_ADMISSION_POLICY_VER.to_le_bytes());
    out
}

fn arg_to_dto_budgeted(bg: &mut CacheBudget<'_>, a: &KotlinCallArg) -> CacheBudgetResult<KtArgDto> {
    let (kind, int_val_str, str_a, flag_a) = match &a.kind {
        KotlinArgKind::IntLiteral(v) => (0, bg.debug_string(v)?, String::new(), false),
        KotlinArgKind::LongLiteral => (1, String::new(), String::new(), false),
        KotlinArgKind::UnsignedLiteral => (2, String::new(), String::new(), false),
        KotlinArgKind::StringLiteral => (3, String::new(), String::new(), false),
        KotlinArgKind::NullLiteral => (4, String::new(), String::new(), false),
        KotlinArgKind::BooleanLiteral => (5, String::new(), String::new(), false),
        KotlinArgKind::CharLiteral => (6, String::new(), String::new(), false),
        KotlinArgKind::FloatLiteral => (7, String::new(), String::new(), false),
        KotlinArgKind::TypedVar { base_type, nullable } => (8, String::new(), bg.string(base_type.as_ref())?, *nullable),
        KotlinArgKind::ParenthesizedLiteral => (9, String::new(), String::new(), false),
        KotlinArgKind::NamedArg => (10, String::new(), String::new(), false),
        KotlinArgKind::ComplexExpr => (11, String::new(), String::new(), false),
    };
    Ok(KtArgDto { kind, int_val_str, str_a, flag_a, is_named: a.is_named, smart_cast_failed: a.smart_cast_failed })
}

fn ext_to_dto_budgeted(bg: &mut CacheBudget<'_>, e: &KotlinFileExtraction) -> CacheBudgetResult<KtParsedDto> {
    let (sr_k, sr_m, sr_s) = match &e.source_root {
        KotlinSourceRoot::Clean {
            module_prefix,
            source_set,
        } => (0, module_prefix.budget_clone(bg)?, source_set.budget_clone(bg)?),
        KotlinSourceRoot::Kmp {
            module_prefix,
            source_set,
        } => (1, module_prefix.budget_clone(bg)?, source_set.budget_clone(bg)?),
        KotlinSourceRoot::Unclassified => (2, String::new(), String::new()),
    };
    let ps = match e.parse_status {
        KotlinParseStatus::Ok => 0,
        KotlinParseStatus::PartialError => 1,
        KotlinParseStatus::Failed => 2,
    };
    Ok(KtParsedDto {
        rel_path: e.rel_path.budget_clone(bg)?,
        body_fp: e.body_fp.budget_clone(bg)?,
        is_admitted: e.is_admitted,
        source_root_kind: sr_k,
        source_root_mod: sr_m,
        source_root_set: sr_s,
        package_name: e.package_name.budget_clone(bg)?,
        poisoned_header: e.poisoned_header,
        parse_status: ps,
        parse_error_count: e.parse_error_count,
        has_wildcard_import: e.has_wildcard_import,
        has_kmp_expect_actual: e.has_kmp_expect_actual,
        module_key: e.module_key.budget_clone(bg)?,
        imports: bg.vec(e.imports.iter(), |bg, imp| Ok(match &imp.kind {
                KotlinImportKind::Explicit { fq_path, alias } => {
                    (0, fq_path.budget_clone(bg)?, alias.budget_clone(bg)?, imp.line)
                }
                KotlinImportKind::Wildcard { package_prefix } => {
                    (1, package_prefix.budget_clone(bg)?, None, imp.line)
                }
            }))?,
        symbols: bg.vec(e.symbols.iter(), |bg, s| Ok({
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
                    key: s.key.budget_clone(bg)?,
                    container: s.container.budget_clone(bg)?,
                    name: s.name.budget_clone(bg)?,
                    qualified_name: s.qualified_name.budget_clone(bg)?,
                    kind: s.kind.budget_clone(bg)?,
                    full_sig: s.full_sig.budget_clone(bg)?,
                    sig_hash: s.sig_hash.budget_clone(bg)?,
                    visibility: vis,
                    modality: mod_,
                    flags,
                    type_params: s.type_params.budget_clone(bg)?,
                    params: bg.vec(s.params.iter(), |bg, p| Ok({
                            (
                                p.name.budget_clone(bg)?,
                                p.type_raw.budget_clone(bg)?,
                                p.base_type.budget_clone(bg)?,
                                p.nullable,
                                p.has_default,
                                p.is_vararg,
                                p.is_val_or_var,
                            )
                        }))?,
                    return_type: s.return_type.budget_clone(bg)?,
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
                    fingerprint: s.fingerprint.as_ref().map(|v| bg.fingerprint_storage(v)).transpose()?,
                }
            }))?,
        supertypes: bg.vec(e.supertypes.iter(), |bg, sup| Ok(KtSupertypeDto {
                owner_class_key: sup.owner_class_key.budget_clone(bg)?,
                owner_ctor_key: sup.owner_ctor_key.budget_clone(bg)?,
                raw_type_name: sup.raw_type_name.budget_clone(bg)?,
                simple_name: sup.simple_name.budget_clone(bg)?,
                is_delegated_by: sup.is_delegated_by,
                has_ctor_args: sup.has_ctor_args,
                ctor_args: bg.vec(sup.ctor_args.iter(), |bg, v| arg_to_dto_budgeted(bg, v))?,
                line: sup.line,
            }))?,
        ctor_delegations: bg.vec(e.ctor_delegations.iter(), |bg, cd| Ok(KtCtorDelegDto {
                owner_class_key: cd.owner_class_key.budget_clone(bg)?,
                ctor_key: cd.ctor_key.budget_clone(bg)?,
                is_this: cd.is_this,
                args: bg.vec(cd.args.iter(), |bg, v| arg_to_dto_budgeted(bg, v))?,
                line: cd.line,
            }))?,
        call_sites: bg.vec(e.call_sites.iter(), |bg, cs| Ok({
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
                        (0, callee_name.budget_clone(bg)?, String::new(), None, None)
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
                            receiver_expr.budget_clone(bg)?,
                            callee_name.budget_clone(bg)?,
                            super_qualifier.budget_clone(bg)?,
                            receiver_binding.as_ref().map(|rb| -> CacheBudgetResult<_> { Ok({
                                (
                                    bg.string(rb.var_name.as_ref())?,
                                    bg.string(rb.base_type.as_ref())?,
                                    rb.nullable,
                                    rb.smart_cast_eligible,
                                )
                            }) }).transpose()?,
                        )
                    }
                    KotlinCallForm::Dynamic {
                        raw_target,
                        is_receiver_dynamic,
                    } => {
                        if *is_receiver_dynamic {
                            flags |= 1 << 7;
                        }
                        (2, raw_target.budget_clone(bg)?, String::new(), None, None)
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
                    enclosing_symbol: bg.string(cs.enclosing_symbol.as_ref())?,
                    enclosing_class_key: bg.opt_string(cs.enclosing_class_key.as_deref())?,
                    flags,
                    form_kind,
                    str_a,
                    str_b,
                    super_qualifier,
                    recv_binding,
                    args: bg.vec(cs.args.iter(), |bg, v| arg_to_dto_budgeted(bg, v))?,
                    local_shadow: encode_sh(&cs.local_shadow),
                    receiver_shadow: encode_sh(&cs.receiver_shadow),
                    line: cs.line,
                }
            }))?,
    })
}

fn res_to_dto_budgeted(
    bg: &mut CacheBudget<'_>,
    res: &FileResolutionOutput<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>, impl DependencyKeyRows>,
    nodes: Vec<IrNodeDto>,
    inv: &KotlinPhysicalInventory,
) -> CacheBudgetResult<KtResolvedDto> {
    Ok(KtResolvedDto {
        nodes,
        edges: bg.vec(res.edges.as_ref().iter(), |bg, e| Ok(IrEdgeDto {
                src: e.src.budget_clone(bg)?,
                dst: e.dst.budget_clone(bg)?,
                rel: if e.fields().relation == RelationKind::Calls {
                    0
                } else {
                    1
                },
                conf: if e.fields().confidence == Confidence::Extracted {
                    0
                } else {
                    1
                },
                prov: match e.fields().kind {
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
                site_file: e.site_file.budget_clone(bg)?,
                site_line: e.site_line,
            }))?,
        unresolved: bg.vec(res.unresolved.as_ref().iter(), |bg, u| Ok({
                let (rk, detail, cands) = match &u.reason {
                    UnresolvedRefReason::ExternalOrMissingModule => (0, String::new(), Vec::new()),
                    UnresolvedRefReason::SymbolNotFoundInModule => (1, String::new(), Vec::new()),
                    UnresolvedRefReason::DynamicReceiver => (2, String::new(), Vec::new()),
                    UnresolvedRefReason::DynamicCallee => (3, String::new(), Vec::new()),
                    UnresolvedRefReason::AmbiguousTarget { candidates } => {
                        (4, String::new(), candidates.budget_clone(bg)?)
                    }
                    UnresolvedRefReason::WildcardSourceUnavailable => {
                        (5, String::new(), Vec::new())
                    }
                    UnresolvedRefReason::UnsupportedBuildConfig { detail } => {
                        (6, detail.budget_clone(bg)?, Vec::new())
                    }
                    _ => (0, String::new(), Vec::new()),
                };
                UnresolvedDto {
                    file: u.file.budget_clone(bg)?,
                    enclosing_symbol: u.enclosing_symbol.budget_clone(bg)?,
                    line: u.line,
                    kind: if u.kind == UnresolvedRefKind::Call {
                        0
                    } else {
                        1
                    },
                    raw_target: u.raw_target.budget_clone(bg)?,
                    reason_kind: rk,
                    detail,
                    candidates: cands,
                }
            }))?,
        file_deps: bg.vec_counted(res.file_deps.keys().count(), res.file_deps.keys(), |bg, d| bg.string(d))?,
        waiter_keys: bg.vec_counted(res.waiter_keys.keys().count(), res.waiter_keys.keys(), |bg, w| bg.string(w))?,
        summary_rel_path: res.summary.rel_path.budget_clone(bg)?,
        summary_module_name: res.summary.module_name.budget_clone(bg)?,
        summary_content_blake3: res.summary.content_blake3.budget_clone(bg)?,
        summary_body_fp: res.summary.body_fp.budget_clone(bg)?,
        summary_resolution_fp: res.summary.resolution_fp.budget_clone(bg)?,
        summary_completeness: if res.summary.resolution_completeness
            == IrResolutionCompleteness::Complete
        {
            0
        } else {
            1
        },
        summary_has_wildcard: res.summary.has_wildcard_import,
        summary_parse_err_cnt: res.summary.parse_error_count,
        file_resolution_fp: res.file_resolution_fp.budget_clone(bg)?,
        resolution_fp: res.resolution_fp.budget_clone(bg)?,
        rejected_kt_paths: bg.vec(inv.rejected_kt_paths.iter(), |bg, v| v.budget_clone(bg))?,
        colocated_java_paths: bg.vec(inv.colocated_java_paths.iter(), |bg, v| v.budget_clone(bg))?,
    })
}

/// Budgeted twin of `declaration_nodes`.
fn declaration_nodes_budgeted(bg: &mut CacheBudget<'_>, ext: &KotlinFileExtraction) -> CacheBudgetResult<Vec<IrNodeDto>> {
    bg.vec(ext.symbols.iter(), |bg, symbol| {
        let fingerprint = symbol.fingerprint.as_ref().map(|f| bg.fingerprint_storage(f)).transpose()?;
        let node = source_node_fields(ext, symbol, fingerprint.as_deref());
        Ok(IrNodeDto {
            canonical_key: bg.string(node.canonical_key)?,
            file_path: bg.string(&ext.rel_path)?,
            module_name: bg.string(node.module_name)?,
            container: bg.opt_string(node.container)?,
            name: bg.string(node.name)?,
            qualified_name: bg.string(node.qualified_name)?,
            kind: bg.string(node.kind)?,
            start_line: node.start_line,
            end_line: node.end_line,
            is_module: node.identity_kind == NodeIdentityKind::Module,
            stability: u8::from(node.identity_stability != IrIdentityStability::DurableCanonical),
            has_parse_error: node.has_parse_error,
            resolution_fp: bg.string(node.resolution_fp)?,
            ast_v2_fp: fingerprint,
        })
    })
}

fn encode_kt_parsed_admitted(
    ext: &KotlinFileExtraction,
    gov: &mut ResourceGovernor,
) -> CacheBudgetResult<(Vec<u8>, crate::resource::AdmissionGuard)> {
    let mut bg = CacheBudget::new(gov, "kotlin-cache-parsed-dto")?;
    let dto = ext_to_dto_budgeted(&mut bg, ext)?;
    let encoded = bg.encode(&dto, &kt_header());
    drop(dto);
    drop(bg);
    encoded
}

/// Governed resolved payload. Declaration nodes come from `ext` for a freshly
/// resolved file, or are cloned from the decoded resolution otherwise.
fn encode_kt_resolved_admitted(
    res: &FileResolutionOutput<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>, impl DependencyKeyRows>,
    ext: Option<&KotlinFileExtraction>,
    inv: &KotlinPhysicalInventory,
    gov: &mut ResourceGovernor,
) -> CacheBudgetResult<(Vec<u8>, crate::resource::AdmissionGuard)> {
    let mut bg = CacheBudget::new(gov, "kotlin-cache-resolved-dto")?;
    let nodes = match ext {
        Some(ext) => declaration_nodes_budgeted(&mut bg, ext)?,
        None => res.nodes.budget_clone(&mut bg)?,
    };
    let dto = res_to_dto_budgeted(&mut bg, res, nodes, inv)?;
    let encoded = bg.encode(&dto, &kt_header());
    drop(dto);
    drop(bg);
    encoded
}

/// Governed Kotlin cache row. `parsed` carries an already admitted parsed
/// payload (cold replay); otherwise the payload is encoded under admission.
fn encode_cache_row_admitted(
    rel: &str, ext: &KotlinFileExtraction,
    res: &FileResolutionOutput<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>, impl DependencyKeyRows>,
    inventory: &KotlinPhysicalInventory,
    parsed: Option<(Vec<u8>, crate::resource::AdmissionGuard)>,
    gov: &mut ResourceGovernor,
) -> CacheBudgetResult<crate::ir_cache::AdmittedCacheRow> {
    let mut meta = CacheBudget::new(gov, "kotlin-cache-row-meta")?;
    let rel_path = meta.string(rel)?;
    let content_blake3 = meta.string(&ext.body_fp)?;
    let body_fp = meta.string(&ext.body_fp)?;
    let file_resolution_fp = meta.string(&res.file_resolution_fp)?;
    let resolution_fp = meta.string(&res.resolution_fp)?;
    let parse_status = meta.string(ext.parse_status.as_str())?;
    let forward_file_deps = meta.tree_set(res.file_deps.keys().map(String::as_str))?;
    let unresolved_waiter_keys = meta.tree_set(res.waiter_keys.keys().map(String::as_str))?;
    let meta_guard = meta.into_guard();
    let (parsed_payload, parsed_guard) = match parsed {
        Some(parsed) => parsed,
        None => encode_kt_parsed_admitted(ext, gov)?,
    };
    let (resolved_payload, resolved_guard) = encode_kt_resolved_admitted(res, Some(ext), inventory, gov)?;
    crate::ir_cache::AdmittedCacheRow::new(
        ExportedPartitionFile {
            partition: "kotlin",
            rel_path,
            content_blake3,
            body_fp,
            file_resolution_fp,
            resolution_fp,
            parse_status,
            resolution_completeness: if res.summary.resolution_completeness == IrResolutionCompleteness::Complete {
                "complete"
            } else {
                "conservative_approximate"
            },
            parse_error_count: ext.parse_error_count,
            has_wildcard_import: ext.has_wildcard_import,
            parsed_payload,
            resolved_payload,
            forward_file_deps,
            dep_group: None,
            unresolved_waiter_keys,
        },
        parsed_guard,
        resolved_guard,
        meta_guard,
    )
}

#[cfg(any(test, feature = "compact-test-support"))]
fn encode_cache_row(
    rel: &str, ext: &KotlinFileExtraction, res: &FileResolutionOutput<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>, impl DependencyKeyRows>,
    inventory: &KotlinPhysicalInventory,
    gov: Option<&mut ResourceGovernor>,
) -> Result<ExportedPartitionFile, IrCacheError> {
    let (row, _p_guard, _r_guard) = encode_cache_row_guarded(rel, ext, res, inventory, gov)?;
    Ok(row)
}

#[cfg(any(test, feature = "compact-test-support"))]
fn encode_cache_row_guarded(
    rel: &str, ext: &KotlinFileExtraction, res: &FileResolutionOutput<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>, impl DependencyKeyRows>,
    inventory: &KotlinPhysicalInventory,
    mut gov: Option<&mut ResourceGovernor>,
) -> Result<(ExportedPartitionFile, Option<crate::resource::AdmissionGuard>, Option<crate::resource::AdmissionGuard>), IrCacheError> {
    let (parsed_payload, p_guard) = encode_kt_parsed_v1_guarded(ext, gov.as_deref_mut())?;
    let (row, r_guard) =
        encode_cache_row_with_parsed_guarded(rel, ext, res, inventory, parsed_payload, gov)?;
    Ok((row, p_guard, r_guard))
}

#[cfg(test)]
fn encode_cache_row_with_parsed(
    rel: &str, ext: &KotlinFileExtraction, res: &FileResolutionOutput<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>, impl DependencyKeyRows>,
    inventory: &KotlinPhysicalInventory, parsed_payload: Vec<u8>,
    gov: Option<&mut ResourceGovernor>,
) -> Result<ExportedPartitionFile, IrCacheError> {
    let (row, _r_guard) =
        encode_cache_row_with_parsed_guarded(rel, ext, res, inventory, parsed_payload, gov)?;
    Ok(row)
}

#[cfg(any(test, feature = "compact-test-support"))]
fn encode_cache_row_with_parsed_guarded(
    rel: &str, ext: &KotlinFileExtraction, res: &FileResolutionOutput<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>, impl DependencyKeyRows>,
    inventory: &KotlinPhysicalInventory, parsed_payload: Vec<u8>,
    gov: Option<&mut ResourceGovernor>,
) -> Result<(ExportedPartitionFile, Option<crate::resource::AdmissionGuard>), IrCacheError> {
    let (resolved_payload, r_guard) = encode_kt_resolved_v1_guarded(res, inventory, gov)?;
    Ok((ExportedPartitionFile {
        partition: "kotlin",
        rel_path: rel.to_owned(),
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
        forward_file_deps: res.file_deps.keys().cloned().collect(),
        dep_group: None,
        unresolved_waiter_keys: res.waiter_keys.keys().cloned().collect(),
    }, r_guard))
}

fn kt_min_str_heap(s: &str) -> usize {
    if s.is_empty() { 0 } else { s.len().max(16) }
}

#[cfg(any(test, feature = "compact-test-support"))]
fn kt_args_wire_lower_bound(args: &[KotlinCallArg], resource: &'static str) -> Result<usize, ResourceBudgetError> {
    use crate::partition_driver::{add_work, rkyv_str_wire_lower_bound};
    let mut wire = crate::partition_driver::mul_work(args.len(), 20, resource)?;
    for arg in args {
        match &arg.kind {
            KotlinArgKind::IntLiteral(_) => {
                wire = add_work(wire, 16, resource)?;
            }
            KotlinArgKind::TypedVar { base_type, .. } => {
                wire = add_work(wire, rkyv_str_wire_lower_bound(base_type), resource)?;
            }
            _ => {}
        }
    }
    Ok(wire)
}

#[cfg(any(test, feature = "compact-test-support"))]
fn kt_parsed_wire_lower_bound(ext: &KotlinFileExtraction) -> Result<usize, ResourceBudgetError> {
    use crate::partition_driver::{add_work, rkyv_str_wire_lower_bound};
    const RES: &str = "kotlin-cache-encode";
    let add = |acc: usize, n: usize| add_work(acc, n, RES);
    let mut wire = add(KT_HEADER_LEN, 64)?;
    wire = add(wire, rkyv_str_wire_lower_bound(&ext.rel_path))?;
    wire = add(wire, rkyv_str_wire_lower_bound(&ext.body_fp))?;
    wire = add(wire, rkyv_str_wire_lower_bound(&ext.package_name))?;
    wire = add(wire, rkyv_str_wire_lower_bound(&ext.module_key))?;
    match &ext.source_root {
        KotlinSourceRoot::Clean { module_prefix, source_set }
        | KotlinSourceRoot::Kmp { module_prefix, source_set } => {
            wire = add(wire, rkyv_str_wire_lower_bound(module_prefix))?;
            wire = add(wire, rkyv_str_wire_lower_bound(source_set))?;
        }
        KotlinSourceRoot::Unclassified => {}
    }
    for imp in &ext.imports {
        wire = add(wire, 16)?;
        match &imp.kind {
            KotlinImportKind::Explicit { fq_path, alias } => {
                wire = add(wire, rkyv_str_wire_lower_bound(fq_path))?;
                if let Some(a) = alias.as_deref() {
                    wire = add(wire, rkyv_str_wire_lower_bound(a))?;
                }
            }
            KotlinImportKind::Wildcard { package_prefix } => {
                wire = add(wire, rkyv_str_wire_lower_bound(package_prefix))?;
            }
        }
    }
    for sym in &ext.symbols {
        wire = add(wire, 64)?;
        wire = add(wire, rkyv_str_wire_lower_bound(&sym.key))?;
        if let Some(c) = sym.container.as_deref() {
            wire = add(wire, rkyv_str_wire_lower_bound(c))?;
        }
        wire = add(wire, rkyv_str_wire_lower_bound(&sym.name))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&sym.qualified_name))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&sym.kind))?;
        if let Some(fs) = sym.full_sig.as_deref() {
            wire = add(wire, rkyv_str_wire_lower_bound(fs))?;
        }
        if let Some(sh) = sym.sig_hash.as_deref() {
            wire = add(wire, rkyv_str_wire_lower_bound(sh))?;
        }
        for tp in &sym.type_params {
            wire = add(wire, rkyv_str_wire_lower_bound(tp))?;
        }
        for p in &sym.params {
            wire = add(wire, 24 + rkyv_str_wire_lower_bound(&p.name)
                + rkyv_str_wire_lower_bound(&p.type_raw) + rkyv_str_wire_lower_bound(&p.base_type))?;
        }
        if let Some(rt) = sym.return_type.as_deref() {
            wire = add(wire, rkyv_str_wire_lower_bound(rt))?;
        }
        if sym.fingerprint.is_some() {
            wire = add(wire, 48)?;
        }
    }
    for sup in &ext.supertypes {
        wire = add(wire, 32 + rkyv_str_wire_lower_bound(&sup.owner_class_key)
            + rkyv_str_wire_lower_bound(&sup.raw_type_name)
            + rkyv_str_wire_lower_bound(&sup.simple_name))?;
        if let Some(ck) = sup.owner_ctor_key.as_deref() {
            wire = add(wire, rkyv_str_wire_lower_bound(ck))?;
        }
        wire = add(wire, kt_args_wire_lower_bound(&sup.ctor_args, RES)?)?;
    }
    for cd in &ext.ctor_delegations {
        wire = add(wire, 24 + rkyv_str_wire_lower_bound(&cd.owner_class_key)
            + rkyv_str_wire_lower_bound(&cd.ctor_key))?;
        wire = add(wire, kt_args_wire_lower_bound(&cd.args, RES)?)?;
    }
    for cs in &ext.call_sites {
        wire = add(wire, 48 + rkyv_str_wire_lower_bound(&cs.enclosing_symbol))?;
        if let Some(ck) = cs.enclosing_class_key.as_deref() {
            wire = add(wire, rkyv_str_wire_lower_bound(ck))?;
        }
        match &cs.form {
            KotlinCallForm::Direct { callee_name, .. } => {
                wire = add(wire, rkyv_str_wire_lower_bound(callee_name))?;
            }
            KotlinCallForm::Qualified {
                receiver_expr,
                callee_name,
                super_qualifier,
                receiver_binding,
                ..
            } => {
                wire = add(wire, rkyv_str_wire_lower_bound(receiver_expr)
                    + rkyv_str_wire_lower_bound(callee_name))?;
                if let Some(sq) = super_qualifier.as_deref() {
                    wire = add(wire, rkyv_str_wire_lower_bound(sq))?;
                }
                if let Some(rb) = receiver_binding {
                    wire = add(wire, 16 + rkyv_str_wire_lower_bound(&rb.var_name)
                        + rkyv_str_wire_lower_bound(&rb.base_type))?;
                }
            }
            KotlinCallForm::Dynamic { raw_target, .. } => {
                wire = add(wire, rkyv_str_wire_lower_bound(raw_target))?;
            }
        }
        wire = add(wire, kt_args_wire_lower_bound(&cs.args, RES)?)?;
    }
    Ok(wire)
}

#[cfg(any(test, feature = "compact-test-support"))]
fn kt_resolved_wire_and_working_bytes(
    res: &FileResolutionOutput<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>, impl DependencyKeyRows>,
    inv: &KotlinPhysicalInventory,
) -> Result<(usize, usize), ResourceBudgetError> {
    use crate::partition_driver::{add_work, mul_work, rkyv_str_wire_lower_bound};
    const RES: &str = "kotlin-cache-encode";
    let add = |acc: usize, n: usize| add_work(acc, n, RES);
    let mut wire = add(KT_HEADER_LEN, 128)?;
    let mut dto_bytes = std::mem::size_of::<KtResolvedDto>();
    dto_bytes = add(dto_bytes, mul_work(res.nodes.len(), std::mem::size_of::<IrNodeDto>(), RES)?)?;
    dto_bytes = add(dto_bytes, mul_work(res.edges.as_ref().len(), std::mem::size_of::<IrEdgeDto>(), RES)?)?;
    dto_bytes = add(dto_bytes, mul_work(res.unresolved.as_ref().len(), std::mem::size_of::<UnresolvedDto>(), RES)?)?;
    for n in &res.nodes {
        wire = add(wire, 48 + rkyv_str_wire_lower_bound(&n.canonical_key)
            + rkyv_str_wire_lower_bound(&n.file_path)
            + rkyv_str_wire_lower_bound(&n.module_name)
            + rkyv_str_wire_lower_bound(&n.name)
            + rkyv_str_wire_lower_bound(&n.qualified_name)
            + rkyv_str_wire_lower_bound(&n.kind)
            + rkyv_str_wire_lower_bound(&n.resolution_fp))?;
        dto_bytes = add(dto_bytes, kt_min_str_heap(&n.canonical_key) + kt_min_str_heap(&n.file_path)
            + kt_min_str_heap(&n.module_name) + kt_min_str_heap(&n.name)
            + kt_min_str_heap(&n.qualified_name) + kt_min_str_heap(&n.kind)
            + kt_min_str_heap(&n.resolution_fp)
            + n.container.as_deref().map_or(0, kt_min_str_heap)
            + n.ast_v2_fp.as_deref().map_or(0, kt_min_str_heap))?;
    }
    for e in res.edges.as_ref() {
        wire = add(wire, 32 + rkyv_str_wire_lower_bound(&e.src)
            + rkyv_str_wire_lower_bound(&e.dst) + rkyv_str_wire_lower_bound(&e.site_file))?;
        dto_bytes = add(dto_bytes, kt_min_str_heap(&e.src) + kt_min_str_heap(&e.dst)
            + kt_min_str_heap(&e.site_file))?;
    }
    for u in res.unresolved.as_ref() {
        wire = add(wire, 32 + rkyv_str_wire_lower_bound(&u.file) + rkyv_str_wire_lower_bound(&u.raw_target))?;
        dto_bytes = add(dto_bytes, kt_min_str_heap(&u.file) + kt_min_str_heap(&u.raw_target)
            + u.enclosing_symbol.as_deref().map_or(0, kt_min_str_heap))?;
        match &u.reason {
            UnresolvedRefReason::AmbiguousTarget { candidates } => {
                dto_bytes = add(dto_bytes, mul_work(candidates.len(), std::mem::size_of::<String>(), RES)?)?;
                for c in candidates {
                    wire = add(wire, rkyv_str_wire_lower_bound(c))?;
                    dto_bytes = add(dto_bytes, kt_min_str_heap(c))?;
                }
            }
            UnresolvedRefReason::UnsupportedBuildConfig { detail } => {
                wire = add(wire, rkyv_str_wire_lower_bound(detail))?;
                dto_bytes = add(dto_bytes, kt_min_str_heap(detail))?;
            }
            _ => {}
        }
    }
    for d in res.file_deps.keys() {
        wire = add(wire, rkyv_str_wire_lower_bound(d))?;
        dto_bytes = add(dto_bytes, std::mem::size_of::<String>() + kt_min_str_heap(d))?;
    }
    for w in res.waiter_keys.keys() {
        wire = add(wire, rkyv_str_wire_lower_bound(w))?;
        dto_bytes = add(dto_bytes, std::mem::size_of::<String>() + kt_min_str_heap(w))?;
    }
    for p in inv.rejected_kt_paths.iter().chain(&inv.colocated_java_paths) {
        wire = add(wire, rkyv_str_wire_lower_bound(p))?;
        dto_bytes = add(dto_bytes, std::mem::size_of::<String>() + kt_min_str_heap(p))?;
    }
    wire = add(wire, rkyv_str_wire_lower_bound(&res.file_resolution_fp)
        + rkyv_str_wire_lower_bound(&res.resolution_fp)
        + rkyv_str_wire_lower_bound(&res.summary.rel_path)
        + rkyv_str_wire_lower_bound(&res.summary.module_name))?;
    Ok((wire, dto_bytes))
}

#[allow(dead_code)]
#[cfg(any(test, feature = "compact-test-support"))]
fn encode_kt_parsed_v1(
    ext: &KotlinFileExtraction,
    gov: Option<&mut ResourceGovernor>,
) -> Result<Vec<u8>, IrCacheError> {
    encode_kt_parsed_v1_guarded(ext, gov).map(|(bytes, _)| bytes)
}

#[cfg(any(test, feature = "compact-test-support"))]
fn encode_kt_parsed_v1_guarded(
    ext: &KotlinFileExtraction,
    gov: Option<&mut ResourceGovernor>,
) -> Result<(Vec<u8>, Option<crate::resource::AdmissionGuard>), IrCacheError> {
    let max_blob = priornoesis_storage::MAX_BLOB_BYTES;
    let wire_lb = kt_parsed_wire_lower_bound(ext).map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
    if wire_lb > max_blob {
        return Err(IrCacheError::CapExceeded(format!(
            "Kotlin parsed wire lower bound {wire_lb} exceeds MAX_BLOB_BYTES {max_blob}"
        )));
    }
    let mut prefix = Vec::with_capacity(KT_HEADER_LEN);
    write_kt_header(&mut prefix);
    if let Some(gov) = gov {
        let dto_bytes = compact_driver::cache_parse_work(ext)
            .map(|c| c.bytes())
            .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
        let _dto_guard = gov
            .try_admit_guard(
                crate::resource::CapacityClass::TransientWorking,
                "kotlin-cache-encode",
                "kotlin-parsed-dto",
                dto_bytes as u64,
            )
            .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
        let dto = ext_to_dto(ext);
        let initial_scratch = (wire_lb / 4).clamp(64 * 1024, max_blob.max(64 * 1024));
        let (bytes, guard) = crate::ir_cache::encode_rkyv_admitted_with_prefix_guarded(
            &dto,
            &prefix,
            max_blob,
            wire_lb,
            initial_scratch,
            gov,
        )?;
        Ok((bytes, Some(guard)))
    } else {
        let dto = ext_to_dto(ext);
        let bytes = crate::ir_cache::encode_rkyv_with_prefix(&dto, &prefix, max_blob)?;
        Ok((bytes, None))
    }
}

/// Owned bytes `dto_to_ext` allocates beyond the deserialized DTO, which it
/// consumes: the converted import, symbol, parameter, supertype, delegation,
/// call-site and argument vectors; the per-symbol key clones; fingerprint
/// parsing (`lang` and hash text plus the 16 decoded bytes); and the shared
/// `Arc<str>` copies of call-site and argument text.
fn kt_parsed_conversion_bytes(
    archived: &ArchivedKtParsedDto, acc: &mut crate::ir_cache::DecodeBytes,
) -> Result<(), ResourceBudgetError> {
    let args = |acc: &mut crate::ir_cache::DecodeBytes, args: &rkyv::vec::ArchivedVec<ArchivedKtArgDto>| {
        acc.rows::<KotlinCallArg>(args.len())?;
        args.iter().filter(|arg| arg.kind == 8).try_for_each(|arg| acc.arc_text(arg.str_a.len()))
    };
    acc.text(&archived.rel_path)?;
    acc.rows::<crate::kotlin_lang::KotlinImport>(archived.imports.len())?;
    acc.rows::<KotlinSymbol>(archived.symbols.len())?;
    for symbol in archived.symbols.iter() {
        acc.text(&archived.rel_path)?;
        acc.opt_text(&symbol.container)?;
        acc.text(&symbol.name)?;
        acc.text(&symbol.kind)?;
        acc.opt_text(&symbol.sig_hash)?;
        acc.rows::<KotlinParam>(symbol.params.len())?;
        if let Some(fp) = symbol.fingerprint.as_ref() {
            acc.add(fp.len())?;
            acc.add(32 + 16)?;
        }
    }
    acc.rows::<crate::kotlin_lang::KotlinSupertypeRef>(archived.supertypes.len())?;
    archived.supertypes.iter().try_for_each(|sup| args(acc, &sup.ctor_args))?;
    acc.rows::<crate::kotlin_lang::KotlinCtorDelegation>(archived.ctor_delegations.len())?;
    archived.ctor_delegations.iter().try_for_each(|cd| args(acc, &cd.args))?;
    acc.rows::<KotlinCallSite>(archived.call_sites.len())?;
    for cs in archived.call_sites.iter() {
        acc.arc_text(cs.enclosing_symbol.len())?;
        if let Some(key) = cs.enclosing_class_key.as_ref() {
            acc.arc_text(key.len())?;
        }
        if let Some(rb) = cs.recv_binding.as_ref() {
            acc.arc_text(rb.0.len())?;
            acc.arc_text(rb.1.len())?;
        }
        args(acc, &cs.args)?;
    }
    Ok(())
}

/// Decodes a stored Kotlin parsed payload under a reservation computed from
/// the validated archive before any owned state is materialized. The
/// returned guard covers the extraction and must outlive it.
fn decode_kt_parsed_admitted(
    bytes: &[u8],
    limits: priornoesis_storage::IrCacheLimits,
    decoded_acc: &mut usize,
    gov: &mut ResourceGovernor,
) -> Result<(KotlinFileExtraction, crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    decode_kt_parsed_admitting(bytes, limits, decoded_acc, gov, false)
}

/// `source`: the payload was encoded by the running cold build, so a denial
/// is a genuine budget failure rather than a cache fallback.
fn decode_kt_parsed_admitting(
    bytes: &[u8],
    limits: priornoesis_storage::IrCacheLimits,
    decoded_acc: &mut usize,
    gov: &mut ResourceGovernor,
    source: bool,
) -> Result<(KotlinFileExtraction, crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    if bytes.len() > limits.max_blob_bytes {
        return Err(IrCacheError::CapExceeded("KTIRV parsed blob exceeds max_blob_bytes".to_string()).into());
    }
    *decoded_acc = decoded_acc.saturating_add(bytes.len());
    if *decoded_acc > limits.max_total_hydrated_bytes {
        return Err(IrCacheError::CapExceeded("KTIRV total bytes exceed max_total_bytes".to_string()).into());
    }
    let (fmt, sem, epoch, adm) = inspect_kt_header(bytes)?;
    if fmt != KT_IR_CACHE_FORMAT_VER
        || sem != KOTLIN_SEMANTICS_COMPAT_VER
        || epoch != KOTLIN_GRAMMAR_EPOCH
        || adm != KT_ADMISSION_POLICY_VER
    {
        return Err(IrCacheError::IncompatiblePartition(format!(
            "KTIRV parsed header mismatch ({fmt},{sem},{epoch},{adm})"
        )).into());
    }
    let body = &bytes[KT_HEADER_LEN..];
    if source {
        crate::ir_cache::decode_archive_admitted_source::<KtParsedDto, _, _>(
            body, gov, "kotlin-cold-cache-decode", kt_parsed_conversion_bytes, |dto| Ok(dto_to_ext(dto)),
        )
    } else {
        crate::ir_cache::decode_archive_admitted::<KtParsedDto, _, _>(
            body, gov, "kotlin-cached-parsed", kt_parsed_conversion_bytes, |dto| Ok(dto_to_ext(dto)),
        )
    }
}
#[cfg(any(test, feature = "compact-test-support"))]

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

#[cfg(any(test, feature = "compact-test-support"))]
fn encode_kt_resolved_v1_guarded(
    res: &FileResolutionOutput<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>, impl DependencyKeyRows>,
    inv: &KotlinPhysicalInventory,
    gov: Option<&mut ResourceGovernor>,
) -> Result<(Vec<u8>, Option<crate::resource::AdmissionGuard>), IrCacheError> {
    let max_blob = priornoesis_storage::MAX_BLOB_BYTES;
    let (wire_lb, dto_bytes) = kt_resolved_wire_and_working_bytes(res, inv)
        .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
    if wire_lb > max_blob {
        return Err(IrCacheError::CapExceeded(format!(
            "Kotlin resolved wire lower bound {wire_lb} exceeds MAX_BLOB_BYTES {max_blob}"
        )));
    }
    let mut prefix = Vec::with_capacity(KT_HEADER_LEN);
    write_kt_header(&mut prefix);
    if let Some(gov) = gov {
        let _dto_guard = gov
            .try_admit_guard(
                crate::resource::CapacityClass::TransientWorking,
                "kotlin-cache-encode",
                "kotlin-resolved-dto",
                dto_bytes as u64,
            )
            .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
        let dto = res_to_dto(res, inv);
        let initial_scratch = (wire_lb / 4).clamp(64 * 1024, max_blob.max(64 * 1024));
        let (bytes, guard) = crate::ir_cache::encode_rkyv_admitted_with_prefix_guarded(
            &dto,
            &prefix,
            max_blob,
            wire_lb,
            initial_scratch,
            gov,
        )?;
        Ok((bytes, Some(guard)))
    } else {
        let dto = res_to_dto(res, inv);
        let bytes = crate::ir_cache::encode_rkyv_with_prefix(&dto, &prefix, max_blob)?;
        Ok((bytes, None))
    }
}

/// Owned bytes that deserializing `archived` and converting it with
/// `dto_to_res` can hold at once: every deserialized string and vector
/// (exact capacities), the converted edge/unresolved vectors and the stable
/// sort scratch, the capability labels, and the dependency, waiter and
/// inventory sets with their transient collection vectors.
fn kt_resolved_decode_bytes(archived: &ArchivedKtResolvedDto) -> Result<usize, ResourceBudgetError> {
    use std::mem::size_of;
    const RESOURCE: &str = "kotlin-cached-resolution";
    let mut bytes = crate::export_index::SummaryCapacity::default();
    let text = |bytes: &mut crate::export_index::SummaryCapacity, s: &rkyv::string::ArchivedString| bytes.add(s.len());
    let opt = |bytes: &mut crate::export_index::SummaryCapacity, s: &rkyv::option::ArchivedOption<rkyv::string::ArchivedString>| {
        s.as_ref().map_or(Ok(()), |s| bytes.add(s.len()))
    };
    let set = |bytes: &mut crate::export_index::SummaryCapacity, items: &rkyv::vec::ArchivedVec<rkyv::string::ArchivedString>| -> Result<(), ResourceBudgetError> {
        let mut collect = crate::ir_cache::DecodeBytes::default();
        collect.rows::<String>(items.len())?;
        collect.collect_tree::<String, ()>(items.len())?;
        bytes.add(collect.bytes())?;
        for item in items.iter() {
            bytes.add(item.len())?;
        }
        Ok(())
    };
    bytes.add(crate::partition_driver::mul_work(archived.nodes.len(), size_of::<IrNodeDto>(), RESOURCE)?)?;
    for node in archived.nodes.iter() {
        for s in [&node.canonical_key, &node.file_path, &node.module_name, &node.name, &node.qualified_name, &node.kind, &node.resolution_fp] {
            text(&mut bytes, s)?;
        }
        opt(&mut bytes, &node.container)?;
        opt(&mut bytes, &node.ast_v2_fp)?;
    }
    let edges = archived.edges.len();
    bytes.add(crate::partition_driver::mul_work(edges, size_of::<IrEdgeDto>() + size_of::<PartitionEdge>(), RESOURCE)?)?;
    for edge in archived.edges.iter() {
        for s in [&edge.src, &edge.dst, &edge.site_file] {
            text(&mut bytes, s)?;
        }
    }
    let unresolved = archived.unresolved.len();
    bytes.add(crate::partition_driver::mul_work(
        unresolved, size_of::<UnresolvedDto>() + size_of::<UnresolvedReference>(), RESOURCE,
    )?)?;
    let mut sort = crate::ir_cache::DecodeBytes::default();
    sort.sort_scratch::<UnresolvedReference>(unresolved)?;
    bytes.add(sort.bytes())?;
    for reference in archived.unresolved.iter() {
        for s in [&reference.file, &reference.raw_target, &reference.detail] {
            text(&mut bytes, s)?;
        }
        opt(&mut bytes, &reference.enclosing_symbol)?;
        bytes.add(crate::partition_driver::mul_work(reference.candidates.len(), size_of::<String>(), RESOURCE)?)?;
        for candidate in reference.candidates.iter() {
            text(&mut bytes, candidate)?;
        }
    }
    for s in [&archived.summary_rel_path, &archived.summary_module_name, &archived.summary_content_blake3,
        &archived.summary_body_fp, &archived.summary_resolution_fp, &archived.file_resolution_fp, &archived.resolution_fp]
    {
        text(&mut bytes, s)?;
    }
    // "kotlin" + parse status + symbol-resolution + call-graph labels.
    bytes.add(64)?;
    set(&mut bytes, &archived.file_deps)?;
    set(&mut bytes, &archived.waiter_keys)?;
    set(&mut bytes, &archived.rejected_kt_paths)?;
    set(&mut bytes, &archived.colocated_java_paths)?;
    Ok(bytes.bytes())
}

/// Decodes a stored Kotlin resolved payload under a reservation computed
/// from the validated archive before any owned state is materialized. The
/// returned guard covers the decoded state and must outlive it.
fn decode_kt_resolved_admitted(
    bytes: &[u8],
    limits: priornoesis_storage::IrCacheLimits,
    decoded_acc: &mut usize,
    parse_status: KotlinParseStatus,
    gov: &mut ResourceGovernor,
) -> Result<((FileResolutionOutput, KotlinPhysicalInventory), crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    if bytes.len() > limits.max_blob_bytes {
        return Err(IrCacheError::CapExceeded("KTIRV resolved blob exceeds max_blob_bytes".to_string()).into());
    }
    *decoded_acc = decoded_acc.saturating_add(bytes.len());
    if *decoded_acc > limits.max_total_hydrated_bytes {
        return Err(IrCacheError::CapExceeded("KTIRV total bytes exceed max_total_bytes".to_string()).into());
    }
    let (fmt, sem, epoch, adm) = inspect_kt_header(bytes)?;
    if fmt != KT_IR_CACHE_FORMAT_VER
        || sem != KOTLIN_SEMANTICS_COMPAT_VER
        || epoch != KOTLIN_GRAMMAR_EPOCH
        || adm != KT_ADMISSION_POLICY_VER
    {
        return Err(IrCacheError::IncompatiblePartition(format!(
            "KTIRV resolved header mismatch ({fmt},{sem},{epoch},{adm})"
        )).into());
    }
    crate::ir_cache::with_checked_cache_archive_gov::<KtResolvedDto, _>(
        &bytes[KT_HEADER_LEN..], gov, "kotlin-cached-resolution", |archived, gov| {
            let owned = kt_resolved_decode_bytes(archived)?;
            let guard = crate::ir_cache::admit_cache_working_set(gov, "kotlin-cached-resolution", &[(1, owned)])?;
            let dto = rkyv::deserialize::<KtResolvedDto, rancor::Error>(archived)
                .map_err(|e| IrCacheError::Codec(format!("KTIRV resolved decode failed: {e}")))?;
            Ok((dto_to_res(dto, parse_status), guard))
        },
    )
}
#[cfg(any(test, feature = "compact-test-support"))]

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

#[cfg(any(test, feature = "compact-test-support"))]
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
        } => (8, String::new(), base_type.to_string(), *nullable),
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
            base_type: std::sync::Arc::from(d.str_a),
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

#[cfg(any(test, feature = "compact-test-support"))]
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
                                    rb.var_name.to_string(),
                                    rb.base_type.to_string(),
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
                    enclosing_symbol: cs.enclosing_symbol.to_string(),
                    enclosing_class_key: cs.enclosing_class_key.as_deref().map(str::to_owned),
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
                                var_name: std::sync::Arc::from(rb.0),
                                base_type: std::sync::Arc::from(rb.1),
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
                    enclosing_symbol: std::sync::Arc::from(cs.enclosing_symbol),
                    enclosing_class_key: cs.enclosing_class_key.map(std::sync::Arc::from),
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

#[cfg(any(test, feature = "compact-test-support"))]
fn res_to_dto(res: &FileResolutionOutput<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>, impl DependencyKeyRows>, inv: &KotlinPhysicalInventory) -> KtResolvedDto {
    KtResolvedDto {
        nodes: res.nodes.clone(),
        edges: res
            .edges
            .as_ref()
            .iter()
            .map(|e| IrEdgeDto {
                src: e.src.clone(),
                dst: e.dst.clone(),
                rel: if e.fields().relation == RelationKind::Calls {
                    0
                } else {
                    1
                },
                conf: if e.fields().confidence == Confidence::Extracted {
                    0
                } else {
                    1
                },
                prov: match e.fields().kind {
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
                site_file: e.site_file.clone(),
                site_line: e.site_line,
            })
            .collect(),
        unresolved: res
            .unresolved
            .as_ref()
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
        file_deps: res.file_deps.keys().cloned().collect(),
        waiter_keys: res.waiter_keys.keys().cloned().collect(),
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
    let mut nodes = d.nodes;
    for node in &mut nodes {
        // Historical hydration maps every nonzero tag to ordinal.
        node.stability = u8::from(node.stability != 0);
    }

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
            PartitionEdge::new(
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

    fn s4_refresh_payload(unresolved: usize) -> Vec<u8> {
        let s = |v: &str| v.to_owned();
        let dto = KtResolvedDto {
            nodes: vec![IrNodeDto {
                canonical_key: s("src/heavy/Heavy.kt::heavyEntry#function"), file_path: s("src/heavy/Heavy.kt"),
                module_name: s("heavy"), container: None, name: s("heavyEntry"), qualified_name: s("heavy.heavyEntry"),
                kind: s("function"), start_line: 3, end_line: 9, is_module: false, stability: 0, has_parse_error: false,
                ast_v2_fp: Some(s("ast-v2:kotlin:1:2:0123456789abcdef0123456789abcdef")), resolution_fp: s("ff00"),
            }],
            edges: vec![IrEdgeDto { src: s("a"), dst: s("b"), rel: 0, conf: 0, prov: 0, site_file: s("src/heavy/Heavy.kt"), site_line: 4 }],
            unresolved: (0..unresolved).map(|i| UnresolvedDto {
                file: s("src/heavy/Heavy.kt"), enclosing_symbol: Some(s("src/heavy/Heavy.kt::heavyEntry#function")),
                line: i as u32, kind: 0, raw_target: format!("missingTarget{i:05}"), reason_kind: if i % 3 == 0 { 4 } else { 0 },
                detail: String::new(), candidates: if i % 3 == 0 { vec![s("x.One"), s("y.Two")] } else { Vec::new() },
            }).collect(),
            file_deps: vec![s("src/tiny/Tiny.kt")],
            waiter_keys: vec![s("kotlin:pkg:tiny")],
            summary_rel_path: s("src/heavy/Heavy.kt"), summary_module_name: s("heavy"), summary_content_blake3: s("c0"),
            summary_body_fp: s("b0"), summary_resolution_fp: s("r0"), summary_completeness: 0, summary_has_wildcard: false,
            summary_parse_err_cnt: 0, file_resolution_fp: s("f0"), resolution_fp: s("r1"),
            rejected_kt_paths: vec![s("src/rejected/Bad.kt")], colocated_java_paths: vec![s("src/trigger/Trigger.java")],
        };
        let mut out = Vec::new();
        write_kt_header(&mut out);
        out.extend_from_slice(&rkyv::to_bytes::<rancor::Error>(&dto).unwrap());
        out
    }

    fn s4_decoded_heap(res: &FileResolutionOutput, inv: &KotlinPhysicalInventory) -> usize {
        use std::mem::size_of;
        let st = |v: &String| v.capacity();
        let ost = |v: &Option<String>| v.as_ref().map_or(0, String::capacity);
        let mut n = res.nodes.capacity() * size_of::<IrNodeDto>() + res.edges.capacity() * size_of::<PartitionEdge>()
            + res.unresolved.capacity() * size_of::<UnresolvedReference>();
        for node in &res.nodes {
            n += st(&node.canonical_key) + st(&node.file_path) + st(&node.module_name) + ost(&node.container) + st(&node.name)
                + st(&node.qualified_name) + st(&node.kind) + ost(&node.ast_v2_fp) + st(&node.resolution_fp);
        }
        for edge in &res.edges {
            n += st(&edge.src) + st(&edge.dst) + st(&edge.site_file) + edge.evidence.capacity() * size_of::<String>();
        }
        for u in &res.unresolved {
            n += st(&u.file) + ost(&u.enclosing_symbol) + st(&u.raw_target);
            if let UnresolvedRefReason::AmbiguousTarget { candidates } = &u.reason {
                n += candidates.capacity() * size_of::<String>() + candidates.iter().map(String::capacity).sum::<usize>();
            }
        }
        let summary = &res.summary;
        n += [&summary.rel_path, &summary.module_name, &summary.content_blake3, &summary.body_fp, &summary.resolution_fp,
            &summary.capability.language, &summary.capability.parse_status, &summary.capability.symbol_resolution,
            &summary.capability.call_graph, &res.file_resolution_fp, &res.resolution_fp].iter().map(|v| v.capacity()).sum::<usize>();
        for set in [&res.file_deps, &res.waiter_keys, &inv.rejected_kt_paths, &inv.colocated_java_paths] {
            n += set.iter().map(|v| v.capacity() + crate::ir_cache::cache_tree_row::<String, ()>()).sum::<usize>();
        }
        n
    }

    #[cfg(feature = "compact-test-support")]
    #[test]
    fn s4_hydration_kotlin_decode_admission_covers_parsed_and_resolved_heavy_rows() {
        use crate::ir_cache::decode_admission_controls::{covered_and_denied, rows};
        let limits = priornoesis_storage::IrCacheLimits::default();
        for (calls, decls) in [(0usize, 0usize), (25, 0), (40, 30), (3_500, 0), (7_000, 0), (0, 2_000), (3_500, 2_000)] {
            let body: String = (0..calls).map(|i| format!("    missingTarget{i:05}(arg{})\n", i % 7)).collect();
            let defs: String = (0..decls).map(|i| format!("fun declared{i:05}(a: Int, b: String?): Int = a\n")).collect();
            let mut srcs = BTreeMap::new();
            srcs.insert("src/heavy/Heavy.kt".to_string(),
                format!("package heavy\n\n{defs}fun heavyEntry() {{\n{body}}}\n").into_bytes());
            srcs.insert("src/tiny/Tiny.kt".to_string(), b"package tiny\n\nfun tinyValue(): Int = 1\n".to_vec());
            let rows = rows(KotlinGraphBuilder::build_from_sources(&srcs).export_cache_entries().unwrap());
            for row in &rows {
                let label = format!("kotlin calls={calls} decls={decls} {}", row.rel_path);
                covered_and_denied(&format!("{label} parsed"), |gov| {
                    decode_kt_parsed_admitted(&row.parsed_payload, limits, &mut 0, gov)
                });
                covered_and_denied(&format!("{label} resolved"), |gov| {
                    decode_kt_resolved_admitted(&row.resolved_payload, limits, &mut 0, KotlinParseStatus::Ok, gov)
                });
                covered_and_denied(&format!("{label} file"), |gov| {
                    let mut inventory = None;
                    let decoded = decode_verified_kt_file_admitted(row, limits, &mut 0, &mut inventory, gov)?;
                    Ok((decoded, inventory))
                });
                covered_and_denied(&format!("{label} cold replay"), |gov| {
                    let len = row.parsed_payload.len();
                    let limits = priornoesis_storage::IrCacheLimits { max_blob_bytes: len, max_total_hydrated_bytes: len, ..limits };
                    decode_kt_parsed_admitted(&row.parsed_payload, limits, &mut 0, gov)
                });
            }
        }
    }

    #[test]
    fn s4_fail7_kotlin_refresh_decode_admission_covers_decoded_state_and_denies_first() {
        use crate::resource::{ResourceBudgetConfig, ResourceGovernor};
        let payload = s4_refresh_payload(3_500);
        let limits = priornoesis_storage::IrCacheLimits::default();
        let mut gov = ResourceGovernor::new(ResourceBudgetConfig::default());
        let ((res, inv), guard) = decode_kt_resolved_admitted(&payload, limits, &mut 0, KotlinParseStatus::Ok, &mut gov).unwrap();
        let heap = s4_decoded_heap(&res, &inv);
        assert!(guard.bytes() as usize >= heap, "reservation {} must cover decoded heap {heap}", guard.bytes());
        assert_eq!(gov.ledger_snapshot().transient_working_bytes, guard.bytes(), "archive scratch released, decode guard held");
        let (plain, plain_inv) = decode_kt_resolved_v1(&payload, limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut 0, KotlinParseStatus::Ok).unwrap();
        assert_eq!((&res.unresolved, &res.edges, &res.file_deps, &inv), (&plain.unresolved, &plain.edges, &plain.file_deps, &plain_inv));
        drop((res, inv));
        drop(guard);
        assert_eq!(gov.ledger_snapshot().transient_working_bytes, 0);

        let mut tight = ResourceGovernor::new(ResourceBudgetConfig { max_working_buffer_bytes: payload.len() as u64 * 2, ..ResourceBudgetConfig::default() });
        let denied = decode_kt_resolved_admitted(&payload, limits, &mut 0, KotlinParseStatus::Ok, &mut tight);
        assert!(matches!(denied, Err(crate::ir_cache::CompactCacheLoadError::Cache(IrCacheError::CapExceeded(_)))));
        assert_eq!(tight.ledger_snapshot().transient_working_bytes, 0, "denial before materialization leaves nothing reserved");
    }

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
                expected_dep_group: e.dep_group,
                expected_waiter_keys: e.unresolved_waiter_keys,
                row_guard: None,
            })
            .collect();

        for (offset, val) in [(8usize, 2u32), (8, 99), (12, 2), (16, 2), (20, 2)] {
            let mut tam: Vec<HydratedPartitionFile> = hydrated
                .iter()
                .map(HydratedPartitionFile::clone_unguarded_for_test)
                .collect();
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
            let mut tam: Vec<HydratedPartitionFile> = hydrated
                .iter()
                .map(HydratedPartitionFile::clone_unguarded_for_test)
                .collect();
            tam[0].parsed_payload[0] = b'X';
            let refs: Vec<_> = tam.iter().collect();
            assert!(matches!(
                KotlinGraphBuilder::from_hydrated_entries(&refs, 16 * 1024 * 1024, 64 * 1024 * 1024, &mut 0),
                Err(IrCacheError::Codec(_))
            ));
        }
        {
            let mut tam: Vec<HydratedPartitionFile> = hydrated
                .iter()
                .map(HydratedPartitionFile::clone_unguarded_for_test)
                .collect();
            tam[0].parsed_payload.truncate(30);
            let refs: Vec<_> = tam.iter().collect();
            assert!(matches!(
                KotlinGraphBuilder::from_hydrated_entries(&refs, 16 * 1024 * 1024, 64 * 1024 * 1024, &mut 0),
                Err(IrCacheError::Codec(_))
            ));
        }
        {
            let mut tam: Vec<HydratedPartitionFile> = hydrated
                .iter()
                .map(HydratedPartitionFile::clone_unguarded_for_test)
                .collect();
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
            let mut tam: Vec<HydratedPartitionFile> = hydrated
                .iter()
                .map(HydratedPartitionFile::clone_unguarded_for_test)
                .collect();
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
                expected_dep_group: e1.dep_group.clone(),
                expected_waiter_keys: e1.unresolved_waiter_keys.clone(),
                row_guard: None,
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
                expected_dep_group: e.dep_group,
                expected_waiter_keys: e.unresolved_waiter_keys,
                row_guard: None,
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
    use crate::export_index::{FileExportSummaries, SummaryCapacity};
    use crate::ir_cache::CacheRowVisitor;
    use crate::partition_driver::{
        add_work, admit_partition_index, admit_working_set, compact_error, DependencySink,
        LanguagePartitionDriver, SourceBatch, SourceBatches, RESOLVER_ROW_WIDTH,
    };
    use crate::publish::PublishError;
    use crate::resource::{AdmissionGuard, BudgetedVec, CapacityClass, ResourceGovernor};
    use crate::workspace_ir::PartitionKind;

    #[derive(Default)]
    pub(crate) struct KotlinPartitionDriver {
        parser: crate::kotlin_lang::KotlinParser,
        exports: FileExportSummaries<KotlinFileExtraction>,
        capture_cache: bool,
        replay: Option<ColdParsedReplay>,
    }

    impl KotlinPartitionDriver {
        pub(crate) fn with_cache_capture(capture_cache: bool) -> Self {
            Self { capture_cache, ..Self::default() }
        }
    }

    struct ColdParsedFile {
        payload: Vec<u8>,
        admission: AdmissionGuard,
    }

    struct ColdParsedReplay {
        files: BudgetedVec<Option<ColdParsedFile>>,
        remaining_bytes: usize,
    }

    impl ColdParsedReplay {
        const PHASE: &str = "compact-builder";
        const RESOURCE: &str = "kotlin-cold-cache-replay";

        fn start(count: usize, governor: &ResourceGovernor) -> Result<Option<Self>, ResourceBudgetError> {
            let rows = crate::partition_driver::mul_work(
                count, std::mem::size_of::<Option<ColdParsedFile>>(), Self::RESOURCE,
            )?;
            let Some(remaining_bytes) = governor.config().max_source_batch_bytes.checked_sub(rows) else {
                return Ok(None);
            };
            let files = governor.budgeted_vec_with_capacity(
                count, CapacityClass::PersistentGraph, Self::PHASE, Self::RESOURCE,
            )?;
            Ok(Some(Self { files, remaining_bytes }))
        }

        fn push(&mut self, ext: &KotlinFileExtraction, gov: &mut ResourceGovernor) -> Result<(), PublishError> {
            let row = self.project(ext, gov)?;
            self.files.try_push(row)?;
            Ok(())
        }

        fn project(
            &mut self, ext: &KotlinFileExtraction, gov: &mut ResourceGovernor,
        ) -> Result<Option<ColdParsedFile>, PublishError> {
            let Some(limit) = self.remaining_bytes.checked_sub(KT_HEADER_LEN) else { return Ok(None) };
            let capacity = cache_parse_work(ext)?;
            if capacity.bytes() > gov.config().max_source_batch_bytes {
                // Select the existing source batch route for a large file before serializing it.
                return Ok(None);
            }
            // The DTO and the governed rkyv writer admit every allocation before
            // it is made; a cache-only working-budget denial skips the replay.
            let encoded = match encode_kt_parsed_admitted(ext, gov) {
                Ok(encoded) => encoded,
                Err(crate::ir_cache::CompactCacheLoadError::Resource(error)) => return Err(error.into()),
                Err(_) => return Ok(None),
            };
            let (encoded, _encoded_guard) = encoded;
            let bytes = encoded.len();
            if bytes > limit.saturating_add(KT_HEADER_LEN) {
                return Ok(None);
            }
            let admission = gov.try_admit_guard(
                CapacityClass::PersistentGraph, Self::PHASE, Self::RESOURCE, bytes as u64,
            )?;
            let mut payload = crate::resource::allocate_admitted_vec(bytes, Self::PHASE, Self::RESOURCE)?;
            payload.extend_from_slice(&encoded);
            drop(encoded);
            self.remaining_bytes -= bytes;
            Ok(Some(ColdParsedFile { payload, admission }))
        }
    }

    #[cfg(test)]
    #[test]
    fn cold_kotlin_replay_skips_unadmitted_payload_and_releases_retained_bytes() {
        let ext = extract_kotlin_file(
            "src/main/kotlin/app/Input.kt",
            b"package app\nfun call(x: Int) { consume(x) }\nfun consume(x: Int) {}",
        );
        let mut governor = ResourceGovernor::new(crate::resource::ResourceBudgetConfig::default()).for_dirty_overlay();
        let mut replay = ColdParsedReplay::start(2, &governor).unwrap().unwrap();

        let before_payload = governor.ledger_snapshot().managed_total_bytes;
        let room = replay.remaining_bytes;
        replay.remaining_bytes = KT_HEADER_LEN;
        crate::resource::with_test_exact_allocation_failure(
            ColdParsedReplay::PHASE, ColdParsedReplay::RESOURCE,
            || replay.push(&ext, &mut governor),
        ).unwrap();
        assert!(replay.files.as_slice()[0].is_none());
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, before_payload);

        replay.remaining_bytes = room;
        replay.push(&ext, &mut governor).unwrap();
        let held = replay.files.pop().unwrap().unwrap();
        assert_eq!(held.payload, encode_kt_parsed_v1(&ext, None).unwrap());
        assert_eq!(
            governor.ledger_snapshot().managed_total_bytes,
            before_payload + held.payload.capacity() as u64,
        );
        drop(held);
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, before_payload);
        drop(replay);
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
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
                    bytes.add(kt_min_str_heap(base_type))?;
                }
            }
        }
        Ok(bytes)
    }

    pub(super) fn cache_parse_work(ext: &KotlinFileExtraction) -> Result<SummaryCapacity, ResourceBudgetError> {
        const RESOURCE: &str = "kotlin-cold-cache-codec";
        fn args(bytes: &mut SummaryCapacity, values: &[KotlinCallArg]) -> Result<(), ResourceBudgetError> {
            // The wire DTO stores an i128 decimal string (39 digits plus
            // optional sign) or the original normalized type text.
            bytes.add(crate::partition_driver::mul_work(values.len(), std::mem::size_of::<KtArgDto>() + 40, RESOURCE)?)?;
            for arg in values {
                if let KotlinArgKind::TypedVar { base_type, .. } = &arg.kind {
                    bytes.add(kt_min_str_heap(base_type))?;
                }
            }
            Ok(())
        }
        let mut bytes = summary_capacity(ext)?;
        bytes.add(std::mem::size_of::<KtParsedDto>() + KT_HEADER_LEN)?;
        bytes.add(crate::partition_driver::mul_work(ext.call_sites.len(), std::mem::size_of::<KtCallSiteDto>(), RESOURCE)?)?;
        bytes.add(crate::partition_driver::mul_work(ext.ctor_delegations.len(), std::mem::size_of::<KtCtorDelegDto>(), RESOURCE)?)?;
        for site in &ext.call_sites {
            bytes.add(kt_min_str_heap(&site.enclosing_symbol))?;
            if let Some(ck) = site.enclosing_class_key.as_deref() {
                bytes.add(kt_min_str_heap(ck))?;
            }
            match &site.form {
                KotlinCallForm::Direct { callee_name, .. } => bytes.text(callee_name)?,
                KotlinCallForm::Dynamic { raw_target, .. } => bytes.text(raw_target)?,
                KotlinCallForm::Qualified { callee_name, receiver_expr, super_qualifier, receiver_binding, .. } => {
                    bytes.texts([callee_name, receiver_expr])?;
                    bytes.texts(super_qualifier)?;
                    if let Some(binding) = receiver_binding {
                        bytes.add(kt_min_str_heap(&binding.var_name))?;
                        bytes.add(kt_min_str_heap(&binding.base_type))?;
                    }
                }
            }
            args(&mut bytes, &site.args)?;
        }
        for delegation in &ext.ctor_delegations {
            bytes.texts([&delegation.owner_class_key, &delegation.ctor_key])?;
            args(&mut bytes, &delegation.args)?;
        }
        for supertype in &ext.supertypes {
            args(&mut bytes, &supertype.ctor_args)?;
        }
        Ok(bytes)
    }

    fn admit_kotlin_index(
        exports: &FileExportSummaries<KotlinFileExtraction>, inventory: &KotlinPhysicalInventory,
        gov: &mut ResourceGovernor,
    ) -> Result<(usize, usize, crate::resource::AdmissionGuard), ResourceBudgetError> {
        const INDEX: &str = "kotlin-declaration-index";
        fn tree_row<K, V>() -> usize {
            12 * (std::mem::size_of::<(K, V)>() + std::mem::size_of::<usize>()) + 128
        }
        fn add_module_path(
            payload: &mut SummaryCapacity, module: &String, path: &String,
        ) -> Result<(), ResourceBudgetError> {
            // Module membership, the module's path bucket and one path member.
            payload.add(tree_row::<String, ()>() + tree_row::<String, BTreeSet<String>>()
                + tree_row::<String, ()>())?;
            payload.texts([module, module, path])
        }

        let mut declarations = 0;
        let mut supers = 0;
        let mut key_bytes = 0;
        let mut path_bytes = 0;
        let mut payload = SummaryCapacity::default();
        let mut max_root_scratch = 0;
        for (_, ext) in exports.iter() {
            declarations = add_work(declarations, ext.symbols.len(), INDEX)?;
            supers = add_work(supers, ext.supertypes.len(), INDEX)?;
            path_bytes = add_work(path_bytes, add_work(ext.rel_path.len(), 128, INDEX)?, INDEX)?;
            for symbol in &ext.symbols {
                key_bytes = add_work(key_bytes, add_work(symbol.key.len(), std::mem::size_of::<String>(), INDEX)?, INDEX)?;
            }

            match &ext.source_root {
                KotlinSourceRoot::Kmp { module_prefix, .. } => {
                    add_module_path(&mut payload, module_prefix, &ext.rel_path)?;
                    if ext.has_kmp_expect_actual {
                        add_module_path(&mut payload, module_prefix, &ext.rel_path)?;
                    }
                }
                KotlinSourceRoot::Clean { module_prefix, source_set } => {
                    if ext.has_kmp_expect_actual {
                        add_module_path(&mut payload, module_prefix, &ext.rel_path)?;
                    }
                    let root_width = add_work(module_prefix.len(), source_set.len(), INDEX)?;
                    max_root_scratch = max_root_scratch.max(root_width);
                    payload.add(tree_row::<RootKey, &'static str>())?;
                    payload.add(root_width)?;
                    if !ext.poisoned_header {
                        payload.add(tree_row::<RootKey, BTreeSet<String>>() + tree_row::<String, ()>())?;
                        payload.add(root_width)?;
                        payload.text(&ext.package_name)?;
                    }
                    for symbol in &ext.symbols {
                        // Foreign exports retain one FQN group per declaration at most.
                        // Borrowed provider triples and source-set keys need backing only.
                        payload.add(tree_row::<String, Vec<(&str, &str, &str)>>()
                            + 4 * std::mem::size_of::<(&str, &str, &str)>()
                            + tree_row::<(&str, &str), BTreeSet<&str>>() + tree_row::<&str, ()>())?;
                        let mut name = symbol.name.len();
                        if !ext.package_name.is_empty() && ext.package_name != "<module>" {
                            name = add_work(name, add_work(ext.package_name.len(), 1, INDEX)?, INDEX)?;
                        }
                        payload.add(crate::partition_driver::mul_work(2, name, INDEX)?.max(8))?;
                        if !ext.poisoned_header && symbol.is_companion && symbol.kind != "module" {
                            if let Some(container) = &symbol.container {
                                payload.add(tree_row::<String, String>())?;
                                let parent = add_work(ext.rel_path.len(), add_work(container.len(), "::#class".len(), INDEX)?, INDEX)?;
                                payload.add(crate::partition_driver::mul_work(2, parent, INDEX)?.max(8))?;
                                payload.text(&symbol.key)?;
                            }
                        }
                    }
                }
                KotlinSourceRoot::Unclassified if ext.has_kmp_expect_actual => {
                    payload.add(tree_row::<String, ()>())?;
                    payload.text(&ext.rel_path)?;
                }
                KotlinSourceRoot::Unclassified => {}
            }
        }
        for path in inventory.rejected_kt_paths.iter().chain(&inventory.colocated_java_paths) {
            path_bytes = add_work(path_bytes, add_work(path.len(), 128, INDEX)?, INDEX)?;
            // Classification chooses either a module membership or a clean-root bucket.
            // The root pieces borrow disjoint parts of the input path before copying.
            payload.add(tree_row::<RootKey, BTreeSet<String>>() + tree_row::<RootKey, ()>()
                + tree_row::<String, ()>())?;
            let root = add_work(path.len(), 16, INDEX)?;
            payload.add(crate::partition_driver::mul_work(2, root, INDEX)?)?;
            payload.text(path)?;
            max_root_scratch = max_root_scratch.max(crate::partition_driver::mul_work(4, root, INDEX)?);
        }
        // Exact declaration and heritage rows already hold their own backing
        // owners. Ordinary publication keeps an aggregate backing allowance.
        let ordinary_rows = if gov.uses_exact_vec_layouts() { 0 } else { declarations };
        let ordinary_supers = if gov.uses_exact_vec_layouts() { 0 } else { supers };
        let index = admit_partition_index(gov, INDEX, &[
            (1, payload.bytes()), (1, max_root_scratch),
            // A declaration enters at most five lists and each ordinary
            // list needs at most four slots per row, including initial capacity.
            (ordinary_rows, 20 * std::mem::size_of::<(usize, KotlinDecl<'_>)>()),
            (ordinary_supers, 4 * std::mem::size_of::<(usize, &str, KotlinBase<'_>)>()),
        ])?;
        Ok((key_bytes, path_bytes, index))
    }

    fn add_kotlin_summary(
        exports: &mut FileExportSummaries<KotlinFileExtraction>,
        mut ext: KotlinFileExtraction, gov: &mut ResourceGovernor,
    ) -> Result<(), ResourceBudgetError> {
        ext.call_sites = Vec::new();
        ext.ctor_delegations = Vec::new();
        let bytes = summary_capacity(&ext)?;
        exports.insert(ext, |ext| std::borrow::Cow::Borrowed(ext.rel_path.as_str()), bytes, gov)
    }

    pub(crate) fn resolve_cached_kotlin_edits(
        rows: &mut Vec<HydratedPartitionFile>, batches: &SourceBatches<'_>,
        limits: priornoesis_storage::IrCacheLimits, gov: &mut ResourceGovernor,
    ) -> Result<(usize, usize), crate::ir_cache::CompactCacheLoadError> {
        use crate::resource::AdmissionGuard;
        use std::mem::size_of;

        validate_kt_cache_headers_admitted(rows.iter(), limits, gov)?;
        let previous = crate::ir_cache::rebuild_partition_rows(rows, batches, crate::workspace_ir::PartitionKind::Kotlin);
        let current_count = batches.entries(PartitionKind::Kotlin).count();
        let mut paths = SummaryCapacity::default();
        for row in &previous {
            paths.add(row.rel_path.len())?;
        }
        for entry in batches.entries(PartitionKind::Kotlin) {
            paths.add(entry.rel_path.len())?;
        }
        for path in batches.inventory.kotlin_inventory.rejected_kt_paths.iter()
            .chain(&batches.inventory.kotlin_inventory.colocated_java_paths)
        {
            paths.add(path.len())?;
        }
        let _plan = admit_working_set(gov, "kotlin-cache-edit-plan", &[
            (previous.len(), 3 * size_of::<String>() + 192),
            (current_count, size_of::<HydratedPartitionFile>() + size_of::<(Vec<u8>, AdmissionGuard)>()
                + size_of::<String>() + 512),
            (8, paths.bytes()),
        ])?;
        let current: Vec<_> = batches.entries(PartitionKind::Kotlin).collect();
        let mut old_changed = FileExportSummaries::default();
        let mut exports = FileExportSummaries::default();
        let mut changed = BTreeSet::new();
        let mut old_inventory = None;
        let mut decoded = 0;
        for row in &previous {
            let ((ext, _), _file_guard) = decode_verified_kt_file_admitted(
                row, limits, &mut decoded, &mut old_inventory, gov,
            )?;
            let unchanged = current.binary_search_by(|entry| entry.rel_path.cmp(&row.rel_path)).ok()
                .is_some_and(|index| {
                    let mut digest = [0; 32];
                    hex::decode_to_slice(&row.content_blake3, &mut digest).is_ok()
                        && digest == current[index].content_blake3
                });
            if unchanged {
                add_kotlin_summary(&mut exports, ext, gov)?;
            } else {
                changed.insert(row.rel_path.clone());
                add_kotlin_summary(&mut old_changed, ext, gov)?;
            }
        }
        let mut parser = crate::kotlin_lang::KotlinParser::default();
        let mut edits = BTreeMap::new();
        for (index, entry) in current.iter().enumerate() {
            if exports.get(&entry.rel_path).is_some() {
                continue;
            }
            let batch = batches.read_batch(entry, gov)?;
            let mut scratch = batch.rust_scratch(gov)?;
            let ext = parser.extract_with_scratch(&entry.rel_path, batch.bytes(), &mut scratch)?;
            parser.reset();
            let (payload, held) = encode_kt_parsed_admitted(&ext, gov)?;
            let (payload, held) = crate::ir_cache::compress_admitted_cache_blob(payload, Some(held), gov)?;
            edits.insert(index, (payload, held));
            changed.insert(entry.rel_path.clone());
            add_kotlin_summary(&mut exports, ext, gov)?;
        }

        let (old_inventory, _old_inventory_guard) = old_inventory.map_or_else(|| (Default::default(), None), |(inv, guard)| (inv, Some(guard)));
        let next_inventory = normalize_inventory(&batches.inventory.kotlin_inventory, &exports);
        let inventory_changed = next_inventory != old_inventory;
        // Provider changes own at most one invalidation key for each old and
        // new declaration, plus their package/root identities.
        let mut decl_keys = SummaryCapacity::default();
        for path in &changed {
            for file in [old_changed.get(path), exports.get(path)].into_iter().flatten() {
                decl_keys.add(file.package_name.len())?;
                decl_keys.add(file.rel_path.len())?;
                for sym in &file.symbols {
                    decl_keys.add(192)?;
                    decl_keys.add(sym.name.len())?;
                    decl_keys.add(sym.qualified_name.len())?;
                    decl_keys.add(file.package_name.len())?;
                }
            }
        }
        let invalidation_hold = admit_working_set(gov, "kotlin-cache-invalidation", &[
            (2, decl_keys.bytes()), (1, paths.bytes()),
        ])?;
        let (mut dirty, waiters) = kotlin_invalidated_files(
            &old_changed, &exports, &old_inventory, &next_inventory, &changed,
        );
        for row in &previous {
            if exports.get(&row.rel_path).is_some()
                && (row.expected_file_deps.iter().any(|target| changed.contains(target))
                    || row.expected_waiter_keys.iter().any(|key| waiters.contains(key)))
            {
                dirty.insert(row.rel_path.clone());
            }
        }
        drop(waiters);
        drop(invalidation_hold);
        drop(old_changed);

        let parsed_count = edits.len();
        let (key_bytes, path_bytes, _index) = admit_kotlin_index(&exports, &next_inventory, gov)?;
        let ctx = WorkspaceIndex::build_with_governor(&exports, &next_inventory, Some(gov))?;
        let mut previous = previous.into_iter().peekable();
        let mut resolved_count = 0;
        for (index, entry) in current.into_iter().enumerate() {
            while previous.peek().is_some_and(|row| row.rel_path < entry.rel_path) {
                previous.next();
            }
            let mut old = previous.next_if(|row| row.rel_path == entry.rel_path);
            let edit = edits.remove(&index);
            if let Some(mut old) = old.take_if(|_| !dirty.contains(&entry.rel_path)) {
                if inventory_changed {
                    let resolved_bytes = old.resolved_payload_admitted(limits, gov)?;
                    let status = exports.get(&entry.rel_path).expect("Kotlin inventory file is retained").parse_status;
                    let ((resolved, _), resolved_guard) = decode_kt_resolved_admitted(&resolved_bytes,
                        limits, &mut 0, status, gov)?;
                    drop(resolved_bytes);
                    // The decode reservation covers `resolved` until it is
                    // destroyed, after the replacement payload is retained.
                    let (new_resolved, new_r_guard) =
                        encode_kt_resolved_admitted(&resolved, None, &next_inventory, gov)?;
                    old.refresh_resolved_payload_admitted(new_resolved, Some(new_r_guard), gov)?;
                    drop(resolved);
                    drop(resolved_guard);
                }
                rows.push(old);
                continue;
            }
            let old = old.as_ref();
            let (ext, payload_len, _parsed_guard) = if let Some((payload, _held)) = edit.as_ref() {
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
                let (ext, decode) = decode_kt_parsed_admitted(
                    &parsed_bytes,
                    priornoesis_storage::IrCacheLimits {
                        max_blob_bytes: usize::MAX,
                        max_total_hydrated_bytes: limits.max_total_hydrated_bytes.max(parsed_bytes.len()),
                        ..limits
                    },
                    &mut 0,
                    gov,
                )?;
                (ext, parsed_bytes.len(), decode)
            } else {
                let row = old.expect("resolution requires old or newly parsed Kotlin payload");
                let parsed_bytes = row.parsed_payload_admitted(limits, gov)?;
                let (ext, decode) = decode_kt_parsed_admitted(
                    &parsed_bytes,
                    priornoesis_storage::IrCacheLimits {
                        max_total_hydrated_bytes: limits.max_total_hydrated_bytes.max(parsed_bytes.len()),
                        ..limits
                    },
                    &mut 0,
                    gov,
                )?;
                (ext, parsed_bytes.len(), decode)
            };
            let _resolution = admit_working_set(gov, "kotlin-resolver-collections", &[
                (ext.symbols.len(), RESOLVER_ROW_WIDTH), (4, payload_len), (4, key_bytes), (4, path_bytes),
            ])?;

            let resolved = resolve_file_with_admission(&ext, &ctx, false, Some(gov))?;
            rows.push(encode_cache_row_admitted(&ext.rel_path, &ext, &resolved, &next_inventory, None, gov)?.into_hydrated(gov)?);
            resolved_count += 1;
        }
        Ok((parsed_count, resolved_count))
    }

    impl LanguagePartitionDriver for KotlinPartitionDriver {
        fn kind(&self) -> PartitionKind {
            PartitionKind::Kotlin
        }

        fn extract_partition(
            &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink, gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            let kind = self.kind();
            if self.capture_cache {
                self.replay = ColdParsedReplay::start(batches.entries(kind).count(), gov)?;
            }
            batches.process(kind, gov, |batch, gov| self.extract_batch(batch, sink, gov))
        }

        fn extract_batch(
            &mut self, batch: &SourceBatch<'_>, sink: &mut CompactGraphSink, gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            let mut scratch = batch.rust_scratch(gov)?;
            let ext = self.parser.extract_with_scratch(&batch.entry.rel_path, batch.bytes(), &mut scratch)?;
            let summary = crate::partition_driver::declaration_file(
                &ext.rel_path, &ext.package_name, &ext.body_fp,
            );
            let file = sink.emit_file(&summary, gov).map_err(compact_error)?;
            crate::partition_driver::visit_borrowed_declarations(
                &ext.symbols, |symbol| symbol.key.as_str(), gov,
                |key, symbol, gov| {
                    let fingerprint = symbol.fingerprint.as_ref().map(Fingerprint::as_storage_string);
                    let fields = source_node_fields(&ext, symbol, fingerprint.as_deref());
                    sink.emit_node_fields(file, key, fields, gov).map_err(compact_error)
                },
            )?;
            if let Some(replay) = self.replay.as_mut() {
                replay.push(&ext, gov)?;
            }
            add_kotlin_summary(&mut self.exports, ext, gov)?;
            self.parser.reset();
            Ok(())
        }

        fn resolve_partition(
            &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink,
            deps: &mut DependencySink, gov: &mut ResourceGovernor,
            mut cache_rows: Option<CacheRowVisitor<'_>>,
        ) -> Result<(), PublishError> {
            let kind = self.kind();
            let exports = std::mem::take(&mut self.exports);
            let (key_bytes, path_bytes, _index) =
                admit_kotlin_index(&exports, &batches.inventory.kotlin_inventory, gov)?;
            let ctx = WorkspaceIndex::build_with_governor(&exports, &batches.inventory.kotlin_inventory, Some(gov))?;
            let mut replay = self.replay.take();
            if let Some(replay) = replay.as_mut() {
                // Both passes traverse the same immutable inventory order.
                replay.files.as_mut_slice().reverse();
            }
            batches.process(kind, gov, |batch, gov| {
                let mut cached = replay.as_mut().and_then(|replay| replay.files.pop()).flatten();
                let _codec;
                let mut scratch;
                let ext = if let Some(cached) = &cached {
                    let len = cached.payload.len();
                    let limits = priornoesis_storage::IrCacheLimits {
                        max_blob_bytes: len, max_total_hydrated_bytes: len, ..Default::default()
                    };
                    let (ext, codec) = decode_kt_parsed_admitting(&cached.payload, limits, &mut 0, gov, true)
                        .map_err(|error| match error {
                            crate::ir_cache::CompactCacheLoadError::Resource(error) => PublishError::from(error),
                            other => std::io::Error::new(std::io::ErrorKind::InvalidData, other.to_string()).into(),
                        })?;
                    _codec = codec;
                    if ext.rel_path != batch.entry.rel_path {
                        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "Kotlin cache replay inventory order changed").into());
                    }
                    ext
                } else {
                    scratch = batch.rust_scratch(gov)?;
                    self.parser.extract_with_scratch(&batch.entry.rel_path, batch.bytes(), &mut scratch)?
                };
                const RESOURCE: &str = "kotlin-resolver-collections";
                // Applicability and ancestry temporaries are reused between
                // calls. Borrowed lookup cohorts and possible copied keys need
                // a single envelope. Taint and dependency paths are unique
                // within the file and can include foreign roots.
                let _resolution = admit_working_set(gov, RESOURCE, &[
                    (ext.symbols.len(), RESOLVER_ROW_WIDTH), (4, batch.bytes().len()),
                    (4, key_bytes), (4, path_bytes),
                ])?;

                let mut resolved = resolve_file_with_admission(&ext, &ctx, false, Some(gov))?;
                sink.update_file(&resolved.summary, gov).map_err(compact_error)?;
                if let Some(capture) = cache_rows.as_deref_mut() {
                    // A replayed parse payload moves into the row with its admission.
                    let replayed = cached.take().map(|cached| (cached.payload, cached.admission));
                    let row = encode_cache_row_admitted(
                        &ext.rel_path, &ext, &resolved, &batches.inventory.kotlin_inventory, replayed, gov,
                    );
                    if !crate::ir_cache::deliver_cache_row(capture, row)? {
                        cache_rows = None;
                    }
                }
                resolved.edges.sort_and_dedup();
                for edge in resolved.edges.iter() {
                    sink.emit_partition_edge(edge, gov).map_err(compact_error)?;
                }
                for unresolved in resolved.unresolved.iter() {
                    sink.emit_unresolved(unresolved, gov).map_err(compact_error)?;
                }
                deps.emit(
                    sink, kind, &ext.rel_path, resolved.file_deps.keys().map(String::as_str),
                    resolved.waiter_keys.keys().map(String::as_str), false, gov,
                )?;
                self.parser.reset();
                Ok(())
            })
        }
    }
}

fn validate_kt_cache_headers<'a>(
    entries: impl IntoIterator<Item = &'a HydratedPartitionFile>,
) -> Result<(), IrCacheError> {
    validate_kt_cache_headers_inner(entries, |entry| {
        let p_hdr = inspect_kt_header(&entry.parsed_payload)?;
        let r_hdr = inspect_kt_header(&entry.resolved_payload)?;
        Ok((p_hdr, r_hdr))
    })
}

fn validate_kt_cache_headers_admitted<'a>(
    entries: impl IntoIterator<Item = &'a HydratedPartitionFile>,
    limits: priornoesis_storage::IrCacheLimits,
    gov: &mut ResourceGovernor,
) -> Result<(), crate::ir_cache::CompactCacheLoadError> {
    validate_kt_cache_headers_inner(entries, |entry| {
        let p_bytes = entry.parsed_payload_admitted(limits, gov)?;
        let p_hdr = inspect_kt_header(&p_bytes)?;
        drop(p_bytes);
        let r_bytes = entry.resolved_payload_admitted(limits, gov)?;
        let r_hdr = inspect_kt_header(&r_bytes)?;
        Ok((p_hdr, r_hdr))
    })
}

fn validate_kt_cache_headers_inner<'a, E: From<IrCacheError>>(
    entries: impl IntoIterator<Item = &'a HydratedPartitionFile>,
    mut inspect: impl FnMut(&HydratedPartitionFile) -> Result<((u32, u32, u32, u32), (u32, u32, u32, u32)), E>,
) -> Result<(), E> {
    let mut seen_hdr: Option<(u32, u32, u32, u32)> = None;
    for entry in entries {
        if entry.partition != "kotlin" {
            return Err(IrCacheError::IncompatiblePartition(format!(
                "expected partition 'kotlin', got '{}'",
                entry.partition
            )).into());
        }
        if !is_kotlin_candidate_path(&entry.rel_path) {
            return Err(IrCacheError::IncompatiblePartition(format!(
                "non-Kotlin path '{}' in Kotlin cache partition",
                entry.rel_path
            )).into());
        }
        let (p_hdr, r_hdr) = inspect(entry)?;
        if p_hdr != r_hdr {
            return Err(IrCacheError::Codec(format!(
                "mixed KTIRV framing between parsed ({p_hdr:?}) and resolved ({r_hdr:?}) for '{}'",
                entry.rel_path
            )).into());
        }
        if let Some(prev) = seen_hdr {
            if prev != p_hdr {
                return Err(IrCacheError::Codec(format!(
                    "mixed KTIRV framing across Kotlin partition entries ({prev:?} vs {p_hdr:?})"
                )).into());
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
            )).into());
        }
    }
    Ok(())
}
#[cfg(any(test, feature = "compact-test-support"))]

fn decode_verified_kt_file(
    entry: &HydratedPartitionFile, max_blob_bytes: usize, max_total_bytes: usize,
    decoded_acc: &mut usize, expected_inv: &mut Option<KotlinPhysicalInventory>,
) -> Result<(KotlinFileExtraction, FileResolutionOutput), IrCacheError> {
    decode_verified_kt_payloads(
        entry,
        &entry.parsed_payload,
        &entry.resolved_payload,
        max_blob_bytes,
        max_total_bytes,
        decoded_acc,
        expected_inv,
    )
}

/// Decodes both payloads of a cached Kotlin row, each under its own exact
/// archive-derived reservation; the returned guard covers both decoded
/// values. The first row's physical inventory is retained in
/// `expected_inv` together with the part of the reservation covering it.
fn decode_verified_kt_file_admitted(
    entry: &HydratedPartitionFile,
    limits: priornoesis_storage::IrCacheLimits,
    decoded_acc: &mut usize,
    expected_inv: &mut Option<(KotlinPhysicalInventory, crate::resource::AdmissionGuard)>,
    gov: &mut ResourceGovernor,
) -> Result<((KotlinFileExtraction, FileResolutionOutput), crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    let parsed_bytes = entry.parsed_payload_admitted(limits, gov)?;
    let (ext, mut guard) = decode_kt_parsed_admitted(&parsed_bytes, limits, decoded_acc, gov)?;
    drop(parsed_bytes);
    if ext.rel_path != entry.rel_path || !ext.is_admitted {
        return Err(IrCacheError::IncompatiblePartition(format!(
            "invalid Kotlin admission metadata for '{}'",
            entry.rel_path
        )).into());
    }
    let resolved_bytes = entry.resolved_payload_admitted(limits, gov)?;
    let ((res, row_inv), resolved_guard) = decode_kt_resolved_admitted(&resolved_bytes, limits, decoded_acc, ext.parse_status, gov)?;
    drop(resolved_bytes);
    guard.absorb(resolved_guard);
    validate_kt_metadata(entry, &ext, &res)?;
    match expected_inv {
        Some((prev_inv, _)) if *prev_inv != row_inv => {
            return Err(IrCacheError::Integrity(format!(
                "mismatched KotlinPhysicalInventory in hydrated entry '{}'",
                entry.rel_path
            )).into());
        }
        Some(_) => {}
        None => {
            let retained = kt_inventory_heap(&row_inv).map_err(crate::ir_cache::CompactCacheLoadError::Resource)?;
            let inv_guard = guard.split_off(retained as u64);
            *expected_inv = Some((row_inv, inv_guard));
        }
    }
    Ok(((ext, res), guard))
}

/// Heap held by a decoded physical inventory: one B-tree node per entry at
/// most plus the path text. `kt_resolved_decode_bytes` admits at least this.
fn kt_inventory_heap(inv: &KotlinPhysicalInventory) -> Result<usize, ResourceBudgetError> {
    let mut bytes = crate::ir_cache::DecodeBytes::default();
    for set in [&inv.rejected_kt_paths, &inv.colocated_java_paths] {
        bytes.tree::<String, ()>(set.len())?;
        set.iter().try_for_each(|path| bytes.add(path.capacity()))?;
    }
    Ok(bytes.bytes())
}
#[cfg(any(test, feature = "compact-test-support"))]

fn decode_verified_kt_payloads(
    entry: &HydratedPartitionFile,
    parsed_payload: &[u8],
    resolved_payload: &[u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
    expected_inv: &mut Option<KotlinPhysicalInventory>,
) -> Result<(KotlinFileExtraction, FileResolutionOutput), IrCacheError> {
    let ext = decode_kt_parsed_v1(
        parsed_payload,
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
        resolved_payload,
        max_blob_bytes,
        max_total_bytes,
        decoded_acc,
        ext.parse_status,
    )?;
    validate_kt_decoded(entry, &ext, &res, row_inv, expected_inv)?;
    Ok((ext, res))
}

/// Metadata and inventory checks of ungoverned decoding.
#[cfg(any(test, feature = "compact-test-support"))]
fn validate_kt_decoded(
    entry: &HydratedPartitionFile,
    ext: &KotlinFileExtraction,
    res: &FileResolutionOutput,
    row_inv: KotlinPhysicalInventory,
    expected_inv: &mut Option<KotlinPhysicalInventory>,
) -> Result<(), IrCacheError> {
    validate_kt_metadata(entry, ext, res)?;
    if let Some(prev_inv) = expected_inv {
        if prev_inv != &row_inv {
            return Err(IrCacheError::Integrity(format!(
                "mismatched KotlinPhysicalInventory in hydrated entry '{}'",
                entry.rel_path
            )));
        }
    } else {
        *expected_inv = Some(row_inv);
    }
    Ok(())
}

/// Row metadata checks shared by governed and ungoverned decoding.
fn validate_kt_metadata(
    entry: &HydratedPartitionFile,
    ext: &KotlinFileExtraction,
    res: &FileResolutionOutput,
) -> Result<(), IrCacheError> {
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
    Ok(())
}

pub(crate) fn cached_kotlin_inventory_matches(
    first: &HydratedPartitionFile, current: &KotlinPhysicalInventory,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<bool, crate::ir_cache::CompactCacheLoadError> {
    let resolved_bytes = first.resolved_payload_admitted(priornoesis_storage::IrCacheLimits::default(), gov)?;
    inspect_kt_header(&resolved_bytes)?;
    crate::ir_cache::with_checked_cache_archive::<KtResolvedDto, _>(
        &resolved_bytes[KT_HEADER_LEN..], gov, "kotlin-cached-physical-inventory", |resolved| {
            Ok(resolved.rejected_kt_paths.len() == current.rejected_kt_paths.len()
                && resolved.rejected_kt_paths.iter().zip(&current.rejected_kt_paths)
                    .all(|(old, live)| old.as_str() == live)
                && resolved.colocated_java_paths.len() == current.colocated_java_paths.len()
                && resolved.colocated_java_paths.iter().zip(&current.colocated_java_paths)
                    .all(|(old, live)| old.as_str() == live))
        },
    )
}

pub(crate) fn emit_cached_kotlin(
    rows: &[HydratedPartitionFile], limits: priornoesis_storage::IrCacheLimits,
    sink: &mut crate::compact_ir::CompactGraphSink,
    mut relationships: Option<&mut crate::partition_driver::DependencySink>,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<(), crate::ir_cache::CompactCacheLoadError> {
    use crate::partition_driver::{compact_error, visit_borrowed_declarations};
    use crate::workspace_ir::PartitionKind;
    if relationships.is_none() {
        validate_kt_cache_headers_admitted(rows, limits, gov)?;
    }
    let mut inventory = None;
    let mut decoded = 0;
    for row in rows {
        if let Some(deps) = relationships.as_deref_mut() {
            let status = match row.parse_status.as_str() {
                "ok" => KotlinParseStatus::Ok,
                "partial_error" => KotlinParseStatus::PartialError,
                "failed" => KotlinParseStatus::Failed,
                _ => return Err(IrCacheError::Integrity("invalid Kotlin cache parse status".into()).into()),
            };
            let (mut resolved, _resolved_guard) = {
                let resolved_bytes = row.resolved_payload_admitted(limits, gov)?;
                let ((resolved, _), guard) = decode_kt_resolved_admitted(&resolved_bytes, limits, &mut decoded, status, gov)?;
                (resolved, guard)
            };
            resolved.edges.sort_unstable();
            resolved.edges.dedup();
            for edge in &resolved.edges {
                sink.emit_partition_edge(edge, gov).map_err(compact_error)?;
            }
            for reference in &resolved.unresolved {
                sink.emit_unresolved(reference, gov).map_err(compact_error)?;
            }
            deps.emit(sink, PartitionKind::Kotlin, &row.rel_path,
                resolved.file_deps.iter().map(String::as_str),
                resolved.waiter_keys.iter().map(String::as_str), false, gov)?;
        } else {
            let ((_, resolved), _file_guard) = decode_verified_kt_file_admitted(
                row, limits, &mut decoded, &mut inventory, gov,
            )?;
            let file = sink.emit_file(&resolved.summary, gov).map_err(compact_error)?;
            visit_borrowed_declarations(
                &resolved.nodes, |node| node.canonical_key.as_str(), gov,
                |key, node, gov| sink.emit_node_fields(file, key, node.compact_fields(), gov).map_err(compact_error),
            )?;
        }
    }
    Ok(())
}

pub(crate) use compact_driver::{resolve_cached_kotlin_edits, KotlinPartitionDriver};

#[cfg(all(test, feature = "lang-kotlin"))]
mod s4_kotlin_ownership_tests {
    use crate::csr::OwnedCsrView;
    use crate::GraphIndexView;
    use crate::ir_cache::{CacheLoadOutcome, CachePolicy, CacheWriteStatus};
    use crate::publish::{GraphPublisher, PublishHooks, PublishOptions, PublishOutcome};
    use priornoesis_storage::IrCacheLimits;

    #[test]
    fn s4_fail3_kotlin_9000_qualified_calls_and_dimensional_controls() {
        let long_ty = "K".repeat(16_384);
        let qual_9000 = "    x0.m()\n".repeat(9_000);
        let kt_qual = format!("package app\nclass {long_ty} {{ fun m() {{}} }}\nfun f(x0: {long_ty}) {{\n{qual_9000}}}\n");
        let dir = tempfile::tempdir().unwrap();
        let g_byp = tempfile::tempdir().unwrap();
        let g_en = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Main.kt"), kt_qual.as_bytes()).unwrap();

        let byp = GraphPublisher::publish_worktree_with_cache_options(
            dir.path(), g_byp.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(), CachePolicy::Bypass, IrCacheLimits::default(),
        ).unwrap();
        assert!(matches!(byp.outcome, PublishOutcome::Published { .. }));

        let en = GraphPublisher::publish_worktree_with_cache_options(
            dir.path(), g_en.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(), CachePolicy::Enabled, IrCacheLimits::default(),
        ).unwrap();
        assert!(matches!(en.outcome, PublishOutcome::Published { .. }));
        assert!(matches!(en.cache_stats.write_status, CacheWriteStatus::QuotaExceededSkipped { .. }));

        // Direct 4608 long-type & warm edit parity
        let dir_d = tempfile::tempdir().unwrap();
        let g_d = tempfile::tempdir().unwrap();
        let dir_4608 = "    target()\n".repeat(4_608);
        let kt_direct = format!("package app\nclass {long_ty}\nfun target() {{}}\nfun f(x0: {long_ty}) {{\n{dir_4608}}}\n");
        std::fs::write(dir_d.path().join("Direct.kt"), kt_direct.as_bytes()).unwrap();
        std::fs::write(dir_d.path().join("Helper.kt"), b"package app\nfun helper() = 1\n").unwrap();
        let c = GraphPublisher::publish_worktree_with_cache_options(
            dir_d.path(), g_d.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(), CachePolicy::Enabled, IrCacheLimits::default(),
        ).unwrap();
        assert_eq!(c.cache_stats.write_status, CacheWriteStatus::Written);

        std::fs::write(dir_d.path().join("Helper.kt"), b"package app\nfun helper() = 2\n").unwrap();
        let w = GraphPublisher::publish_worktree_with_cache_options(
            dir_d.path(), g_d.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(), CachePolicy::Enabled, IrCacheLimits::default(),
        ).unwrap();
        assert_eq!(w.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(w.cache_stats.write_status, CacheWriteStatus::Written);

        let g_d_byp = tempfile::tempdir().unwrap();
        let fresh = GraphPublisher::publish_worktree_with_cache_options(
            dir_d.path(), g_d_byp.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(), CachePolicy::Bypass, IrCacheLimits::default(),
        ).unwrap();
        let (PublishOutcome::Published { manifest: wm, .. }, PublishOutcome::Published { manifest: fm, .. }) =
            (w.outcome, fresh.outcome) else { panic!("expected published"); };
        let wl = GraphPublisher::layout_for_worktree(dir_d.path(), g_d.path()).unwrap();
        let fl = GraphPublisher::layout_for_worktree(dir_d.path(), g_d_byp.path()).unwrap();
        let wv = OwnedCsrView::open_for_manifest(&wl, &wm).unwrap();
        let fv = OwnedCsrView::open_for_manifest(&fl, &fm).unwrap();
        assert_eq!(wv.node_count(), fv.node_count());
        assert_eq!(wv.edge_count(), fv.edge_count());
        for fpath in ["Direct.kt", "Helper.kt"] {
            let ws = wv.symbols_in_file(fpath);
            let fs = fv.symbols_in_file(fpath);
            let wkeys: Vec<_> = ws.iter().map(|s| &s.canonical_key).collect();
            let fkeys: Vec<_> = fs.iter().map(|s| &s.canonical_key).collect();
            assert_eq!(wkeys, fkeys);
            for (wn, fn_) in ws.iter().zip(fs.iter()) {
                assert_eq!(wv.outgoing_edges(wn.id).len(), fv.outgoing_edges(fn_.id).len());
            }
        }
    }
}
