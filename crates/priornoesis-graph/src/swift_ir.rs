//! Swift IR graph builder, same-file-only 6-family resolver (`SW-S1`, `SW-S3`, `SW-S4`,
//! `SW-S5a`, `SW-S6`, `SW-S8`), zero closed-world heuristics (`SW-B-F01`), and lossless `SWIRV` v1
//! per-file cache codec.

use crate::compact_ir::PartitionEdge;
use crate::ast_v2::SWIFT_GRAMMAR_EPOCH;
#[cfg(any(test, feature = "compact-test-support"))]
use crate::ir::GraphIr;
use crate::ir::{
    EdgeProvenanceKind, FileInvalidationRecord, FileIrSummary, IncrementalUpdateReport,
    InvalidationReason, IrIdentityStability, IrInvariantError,
    IrResolutionCompleteness, NodeIdentityKind, ReverseDependencyIndex, UnresolvedRefKind,
    UnresolvedRefReason, UnresolvedReference,
};
use crate::partition_driver::ResolverVec;
use crate::resource::{ResourceBudgetError, ResourceGovernor};
use crate::ir_cache::{ExportedPartitionFile, HydratedPartitionFile, IrCacheError};
use crate::scanner::{
    is_swift_candidate_path, is_swift_source_admitted, SwiftPhysicalInventory,
    SWIFT_SEMANTICS_COMPAT_VER,
};
use crate::swift_lang::{
    extract_swift_file, SwiftArgKind, SwiftCallArg, SwiftCallForm, SwiftCallSite,
    SwiftCallableDispatch, SwiftFileExtraction, SwiftImport, SwiftInheritanceEntry,
    SwiftLexicalBlock, SwiftLocalBinding, SwiftParamSpec, SwiftParseStatus, SwiftSymbol,
    SwiftVisibility,
};
#[cfg(any(test, feature = "compact-test-support"))]
use crate::workspace_ir::LanguagePartition;
use crate::{FileCapability, RelationKind};
use priornoesis_symbol::{Fingerprint, SymbolKey};
#[cfg(any(test, feature = "compact-test-support"))]
use rkyv::rancor;
use std::collections::{BTreeMap, BTreeSet};

pub const SW_IR_CACHE_MAGIC: &[u8; 8] = b"SWIRV\0\0\0";
pub const SW_IR_CACHE_FORMAT_VER: u32 = 2;
pub const SW_ADMISSION_POLICY_VER: u32 = 1;
const SW_HEADER_LEN: usize = 24;

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileResolutionOutput<E = Vec<PartitionEdge>, U = Vec<UnresolvedReference>> {
    nodes: Vec<SwIrNodeDto>,
    edges: E,
    unresolved: U,
    file_deps: BTreeSet<String>,
    waiter_keys: BTreeSet<String>,
    summary: FileIrSummary,
    file_resolution_fp: String,
    resolution_fp: String,
}

#[derive(Debug, Clone)]
#[cfg(any(test, feature = "compact-test-support"))]
pub struct SwiftGraphBuilder {
    extractions: BTreeMap<String, SwiftFileExtraction>,
    per_file: BTreeMap<String, FileResolutionOutput>,
    inventory: SwiftPhysicalInventory,
    graph: GraphIr,
}

#[cfg(any(test, feature = "compact-test-support"))]
impl SwiftGraphBuilder {
    pub fn build_from_sources(sources: &BTreeMap<String, Vec<u8>>) -> Self {
        Self::build_from_sources_with_inventory(sources, &SwiftPhysicalInventory::default())
    }

    pub fn build_from_sources_with_inventory(
        sources: &BTreeMap<String, Vec<u8>>,
        inventory: &SwiftPhysicalInventory,
    ) -> Self {
        let mut extractions = BTreeMap::new();
        for (raw_rel, bytes) in sources {
            let rel = normalize_rel(raw_rel);
            if is_swift_candidate_path(&rel) && is_swift_source_admitted(&rel, bytes) {
                extractions.insert(rel.clone(), extract_swift_file(&rel, bytes));
            }
        }
        let norm_inv = normalize_inventory(inventory, &extractions);
        let mut per_file = BTreeMap::new();
        for (rel, ext) in &extractions {
            per_file.insert(rel.clone(), resolve_file(ext));
        }
        let graph = assemble_graph(&per_file);
        Self {
            extractions,
            per_file,
            inventory: norm_inv,
            graph,
        }
    }

    pub fn known_swift_inventory(&self) -> &SwiftPhysicalInventory {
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
        next_inventory: Option<&SwiftPhysicalInventory>,
        check_fn: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        let mut next_extractions = self.extractions.clone();
        let mut rep = IncrementalUpdateReport::default();
        let mut dirty_files = BTreeSet::new();
        let mut reasons: BTreeMap<String, BTreeSet<InvalidationReason>> = BTreeMap::new();

        for raw_rem in removed_sources {
            let rem = normalize_rel(raw_rem);
            if next_extractions.remove(&rem).is_some() {
                reasons
                    .entry(rem)
                    .or_default()
                    .insert(InvalidationReason::FileDeleted);
            }
        }

        for (raw_rel, bytes) in updated_sources {
            let rel = normalize_rel(raw_rel);
            if !is_swift_candidate_path(&rel) {
                continue;
            }
            if !is_swift_source_admitted(&rel, bytes) {
                if next_extractions.remove(&rel).is_some() {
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
            let ext = extract_swift_file(&rel, bytes);
            rep.parsed_file_count += 1;
            rep.parse_call_count += 1;
            rep.reparsed_files.insert(rel.clone());
            next_extractions.insert(rel.clone(), ext);
            dirty_files.insert(rel);
        }
        if rep.parsed_file_count > 0 {
            rep.parser_init_count = 1;
        }

        let next_inv = if let Some(explicit) = next_inventory {
            normalize_inventory(explicit, &next_extractions)
        } else {
            let mut inv = self.inventory.clone();
            for raw_rem in removed_sources {
                inv.rejected_swift_paths.remove(&normalize_rel(raw_rem));
            }
            for (raw_rel, bytes) in updated_sources {
                let rel = normalize_rel(raw_rel);
                if is_swift_candidate_path(&rel) {
                    if is_swift_source_admitted(&rel, bytes) {
                        inv.rejected_swift_paths.remove(&rel);
                    } else {
                        inv.rejected_swift_paths.insert(rel);
                    }
                }
            }
            inv
        };

        // Strict same-file isolation (SW-B-F01): inventory changes NEVER invalidate admitted file
        // resolutions, and changing/adding/removing one file NEVER re-resolves unchanged files.
        let mut next_per_file = BTreeMap::new();
        for (p, ext) in &next_extractions {
            if dirty_files.contains(p) || !self.per_file.contains_key(p) {
                let out = resolve_file(ext);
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
            if entry.partition != "swift" {
                return Err(IrCacheError::IncompatiblePartition(format!(
                    "expected partition 'swift', got '{}'",
                    entry.partition
                )));
            }
            if !is_swift_candidate_path(&entry.rel_path) {
                return Err(IrCacheError::IncompatiblePartition(format!(
                    "non-Swift path '{}' in Swift cache partition",
                    entry.rel_path
                )));
            }
            let p_hdr = inspect_sw_header(&entry.parsed_payload)?;
            let r_hdr = inspect_sw_header(&entry.resolved_payload)?;
            if p_hdr != r_hdr {
                return Err(IrCacheError::Codec(format!(
                    "mixed SWIRV framing between parsed ({p_hdr:?}) and resolved ({r_hdr:?}) for '{}'",
                    entry.rel_path
                )));
            }
            if let Some(prev) = seen_hdr {
                if prev != p_hdr {
                    return Err(IrCacheError::Codec(format!(
                        "mixed SWIRV framing across Swift partition entries ({prev:?} vs {p_hdr:?})"
                    )));
                }
            } else {
                seen_hdr = Some(p_hdr);
            }
        }
        if let Some((fmt, sem, epoch, adm)) = seen_hdr {
            if fmt != SW_IR_CACHE_FORMAT_VER
                || sem != SWIFT_SEMANTICS_COMPAT_VER
                || epoch != SWIFT_GRAMMAR_EPOCH
                || adm != SW_ADMISSION_POLICY_VER
            {
                return Err(IrCacheError::IncompatiblePartition(format!(
                    "Swift cache header ({fmt}, {sem}, {epoch}, {adm}) != expected ({SW_IR_CACHE_FORMAT_VER}, {SWIFT_SEMANTICS_COMPAT_VER}, {SWIFT_GRAMMAR_EPOCH}, {SW_ADMISSION_POLICY_VER})"
                )));
            }
        }

        let mut expected_inv: Option<SwiftPhysicalInventory> = None;
        for entry in entries {
            let ext = decode_sw_parsed_v1(
                &entry.parsed_payload,
                max_blob_bytes,
                max_total_bytes,
                decoded_acc,
            )?;
            if ext.rel_path != entry.rel_path || !ext.is_admitted {
                return Err(IrCacheError::IncompatiblePartition(format!(
                    "invalid Swift admission metadata for '{}'",
                    entry.rel_path
                )));
            }
            let (res, row_inv) = decode_sw_resolved_v1(
                &entry.resolved_payload,
                max_blob_bytes,
                max_total_bytes,
                decoded_acc,
            )?;
            if ext.body_fp != entry.content_blake3
                || ext.body_fp != entry.body_fp
                || res.file_resolution_fp != entry.file_resolution_fp
                || res.resolution_fp != entry.resolution_fp
            {
                return Err(IrCacheError::IncompatiblePartition(format!(
                    "stale or mismatched Swift cache metadata for '{}'",
                    entry.rel_path
                )));
            }
            if !res.file_deps.is_empty()
                || !res.waiter_keys.is_empty()
                || res.file_deps != entry.expected_file_deps
                || res.waiter_keys != entry.expected_waiter_keys
            {
                return Err(IrCacheError::Integrity(format!(
                    "invalid Swift file_deps/waiters for '{}'",
                    entry.rel_path
                )));
            }
            if let Some(prev_inv) = &expected_inv {
                if prev_inv != &row_inv {
                    return Err(IrCacheError::Integrity(format!(
                        "mismatched SwiftPhysicalInventory in hydrated entry '{}'",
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
            out.push(encode_cache_row(rel, ext, res, &self.inventory)?);
        }
        Ok(out)
    }
}

#[cfg(any(test, feature = "compact-test-support"))]
impl LanguagePartition for SwiftGraphBuilder {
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
        SwiftGraphBuilder::export_cache_entries(self)
    }
}

fn normalize_rel(raw: &str) -> String {
    raw.replace('\\', "/").trim_start_matches("./").to_string()
}

fn normalize_inventory(
    inv: &SwiftPhysicalInventory,
    extractions: &BTreeMap<String, SwiftFileExtraction>,
) -> SwiftPhysicalInventory {
    let mut out = SwiftPhysicalInventory::default();
    for raw_r in &inv.rejected_swift_paths {
        let r = normalize_rel(raw_r);
        if is_swift_candidate_path(&r) && !extractions.contains_key(&r) {
            out.rejected_swift_paths.insert(r);
        }
    }
    out
}

#[cfg(any(test, feature = "compact-test-support"))]
fn assemble_graph(per_file: &BTreeMap<String, FileResolutionOutput>) -> GraphIr {
    let mut graph = GraphIr::default();
    for (rel, out) in per_file {
        graph.files.insert(rel.clone(), out.summary.clone());
        for node in &out.nodes {
            graph.nodes.insert(node.canonical_key.clone(), std::sync::Arc::new(node.compact_fields().to_legacy_node(&node.file_path)));
        }
        graph.edges.extend(out.edges.iter().map(PartitionEdge::to_legacy_edge).map(std::sync::Arc::new));
        graph
            .unresolved_references
            .extend(out.unresolved.iter().cloned().map(std::sync::Arc::new));
    }
    graph.dependencies = ReverseDependencyIndex::default();
    graph
}

// ---------------------------------------------------------------------------
// Per-File Same-File Resolution (`SW-S1`, `SW-S3`, `SW-S4`, `SW-S5a`, `SW-S6`, `SW-S8`)
// ---------------------------------------------------------------------------

struct SwiftScopeRows<T> {
    rows: Vec<T>,
    _admission: Option<crate::resource::AdmissionGuard>,
}

impl<T> SwiftScopeRows<T> {
    fn new(
        governor: Option<&ResourceGovernor>, count: usize, resource: &'static str,
    ) -> Result<Self, ResourceBudgetError> {
        if let Some(governor) = governor {
            let admission = crate::partition_driver::admit_working_set(
                &mut governor.clone(), resource, &[(count, std::mem::size_of::<T>())],
            )?;
            let rows = crate::resource::allocate_admitted_vec(count, "compact-builder", resource)?;
            return Ok(Self { rows, _admission: Some(admission) });
        }
        Ok(Self { rows: Vec::with_capacity(count), _admission: None })
    }
}

impl<T> std::ops::Deref for SwiftScopeRows<T> {
    type Target = Vec<T>;

    fn deref(&self) -> &Self::Target {
        &self.rows
    }
}

impl<T> std::ops::DerefMut for SwiftScopeRows<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.rows
    }
}

struct SwiftSuperclassRows<'a>(SwiftScopeRows<(&'a str, &'a SwiftSymbol)>);

impl<'a> SwiftSuperclassRows<'a> {
    fn insert(&mut self, subclass: &'a str, superclass: &'a SwiftSymbol) {
        match self.0.binary_search_by_key(&subclass, |(key, _)| *key) {
            Ok(index) => self.0[index].1 = superclass,
            Err(index) => self.0.insert(index, (subclass, superclass)),
        }
    }

    fn get(&self, subclass: &str) -> Option<&'a SwiftSymbol> {
        self.0.binary_search_by_key(&subclass, |(key, _)| *key)
            .ok().map(|index| self.0[index].1)
    }
}

struct SwiftScopeIndex<K, V> {
    keys: SwiftScopeRows<K>,
    values: SwiftScopeRows<V>,
}

impl<K: Ord, V> SwiftScopeIndex<K, V> {
    fn new(
        entries: impl Iterator<Item = (K, V)> + Clone, governor: Option<&ResourceGovernor>,
    ) -> Result<Self, ResourceBudgetError> {
        let count = entries.clone().count();
        let mut order = SwiftScopeRows::new(governor, count, "swift-resolver-index-order")?;
        order.rows.extend(entries.enumerate().map(|(index, (key, value))| (key, index, value)));
        order.rows.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let mut keys = SwiftScopeRows::new(governor, count, "swift-resolver-index-keys")?;
        let mut values = SwiftScopeRows::new(governor, count, "swift-resolver-index-values")?;
        for (key, _, value) in order.rows {
            keys.rows.push(key);
            values.rows.push(value);
        }
        Ok(Self { keys, values })
    }

    fn get<Q: Ord + ?Sized>(&self, key: &Q) -> Option<&[V]>
    where
        K: std::borrow::Borrow<Q>,
    {
        let first = self.keys.rows.partition_point(|candidate| candidate.borrow() < key);
        let end = first + self.keys.rows[first..].partition_point(|candidate| candidate.borrow() == key);
        (first < end).then(|| &self.values.rows[first..end])
    }

    fn get_last<Q: Ord + ?Sized>(&self, key: &Q) -> Option<&V>
    where
        K: std::borrow::Borrow<Q>,
    {
        self.get(key)?.last()
    }
}

struct FileScope<'a> {
    ext: &'a SwiftFileExtraction,
    governor: Option<ResourceGovernor>,
    sym_by_key: SwiftScopeIndex<&'a str, &'a SwiftSymbol>,
    blocks_by_id: SwiftScopeIndex<usize, &'a SwiftLexicalBlock>,
    bindings_by_block: SwiftScopeIndex<usize, &'a SwiftLocalBinding>,
    top_types_by_name: SwiftScopeIndex<&'a str, &'a SwiftSymbol>,
    top_funcs_by_name: SwiftScopeIndex<&'a str, &'a SwiftSymbol>,
    top_vars_by_name: SwiftScopeIndex<&'a str, &'a SwiftSymbol>,
    nested_funcs_by_block_name: SwiftScopeIndex<(usize, &'a str), &'a SwiftSymbol>,
    methods_by_owner_name: SwiftScopeIndex<(&'a str, &'a str), &'a SwiftSymbol>,
    inits_by_owner: SwiftScopeIndex<&'a str, &'a SwiftSymbol>,
}

impl<'a> FileScope<'a> {
    fn new(ext: &'a SwiftFileExtraction, governor: Option<&ResourceGovernor>) -> Result<Self, ResourceBudgetError> {
        let is_top = |symbol: &SwiftSymbol| symbol.container.is_none() && symbol.enclosing_block_id == 0;
        let top = ext.symbols.iter().filter(|symbol| is_top(symbol));
        let functions = ext.symbols.iter().filter(|symbol| symbol.kind == "function");
        let sym_by_key = SwiftScopeIndex::new(ext.symbols.iter().map(|sym| (sym.key.as_str(), sym)), governor)?;
        let blocks_by_id = SwiftScopeIndex::new(ext.blocks.iter().map(|block| (block.id, block)), governor)?;
        let bindings_by_block = SwiftScopeIndex::new(ext.local_bindings.iter().map(|binding| (binding.block_id, binding)), governor)?;
        let top_types_by_name = SwiftScopeIndex::new(top.clone().filter_map(|symbol| {
            matches!(symbol.kind.as_str(), "struct" | "class" | "enum" | "actor" | "protocol")
                .then_some((symbol.name.as_str(), symbol))
        }), governor)?;
        let top_funcs_by_name = SwiftScopeIndex::new(functions.clone().filter_map(|symbol| {
            is_top(symbol).then_some((symbol.name.as_str(), symbol))
        }), governor)?;
        let top_vars_by_name = SwiftScopeIndex::new(top.filter_map(|symbol| {
            (symbol.kind == "variable").then_some((symbol.name.as_str(), symbol))
        }), governor)?;
        let nested_funcs_by_block_name = SwiftScopeIndex::new(functions.filter_map(|symbol| {
            (!is_top(symbol)).then_some(((symbol.enclosing_block_id, symbol.name.as_str()), symbol))
        }), governor)?;
        let methods_by_owner_name = SwiftScopeIndex::new(ext.symbols.iter().filter(|symbol| symbol.kind == "method").filter_map(|symbol| {
            Some(((symbol.owner_type_key.as_deref()?, symbol.name.as_str()), symbol))
        }), governor)?;
        let inits_by_owner = SwiftScopeIndex::new(ext.symbols.iter().filter(|symbol| symbol.kind == "constructor").filter_map(|symbol| {
            Some((symbol.owner_type_key.as_deref()?, symbol))
        }), governor)?;

        Ok(Self {
            ext,
            governor: governor.cloned(),
            sym_by_key,
            blocks_by_id,
            bindings_by_block,
            top_types_by_name,
            top_funcs_by_name,
            top_vars_by_name,
            nested_funcs_by_block_name,
            methods_by_owner_name,
            inits_by_owner,
        })
    }

    fn candidate_keys<'b>(
        &self, keys: impl Iterator<Item = &'b str> + Clone,
    ) -> Result<SwiftScopeRows<String>, ResourceBudgetError> {
        let mut candidates = SwiftScopeRows::new(self.governor.as_ref(), keys.clone().count(), "swift-resolver-candidate-rows")?;
        let Some(governor) = self.governor.as_ref() else {
            candidates.rows.extend(keys.map(str::to_owned));
            return Ok(candidates);
        };
        const RESOURCE: &str = "swift-resolver-candidate-text";
        let bytes = keys.clone().try_fold(0, |len, key| crate::partition_driver::add_work(len, key.len(), RESOURCE))?;
        let reservation = crate::partition_driver::admit_working_set(&mut governor.clone(), RESOURCE, &[(1, bytes)])?;
        candidates._admission.as_mut().expect("admitted candidate rows").absorb(reservation);
        for key in keys {
            let mut text = crate::resource::allocate_admitted_vec(key.len(), "compact-builder", RESOURCE)?;
            text.extend_from_slice(key.as_bytes());
            candidates.rows.push(String::from_utf8(text).expect("copied UTF-8 Swift key"));
        }
        Ok(candidates)
    }

    fn has_local_binding_in_chain(
        &self,
        start_block: usize,
        stop_before_block: Option<usize>,
        name: &str,
        before_byte: usize,
    ) -> bool {
        let mut cur = Some(start_block);
        while let Some(bid) = cur {
            if Some(bid) == stop_before_block {
                break;
            }
            if let Some(blk) = self.blocks_by_id.get_last(&bid) {
                if blk
                    .unmodeled_binding_after_byte
                    .is_some_and(|off| off <= before_byte)
                {
                    return true;
                }
            }
            if let Some(list) = self.bindings_by_block.get(&bid) {
                if list
                    .iter()
                    .any(|b| b.name == name && b.decl_start_byte < before_byte)
                {
                    return true;
                }
            }
            cur = self.blocks_by_id.get_last(&bid).and_then(|b| b.parent_id);
        }
        false
    }

    fn enclosing_type_member_callable(&self, call: &SwiftCallSite) -> Option<&'a SwiftSymbol> {
        let owner_ty_key = call.enclosing_type_key.as_deref()?;
        let mut cur = Some(call.block_id);
        while let Some(bid) = cur {
            let blk = self.blocks_by_id.get_last(&bid)?;
            if !blk.in_callable_scope {
                break;
            }
            if let Some(ref ckey) = blk.owner_callable_key {
                if let Some(&sym) = self.sym_by_key.get_last(ckey.as_str()) {
                    if sym.owner_type_key.as_deref() == Some(owner_ty_key)
                        && matches!(sym.kind.as_str(), "method" | "constructor")
                    {
                        return Some(sym);
                    }
                }
            }
            cur = blk.parent_id;
        }
        None
    }

    fn is_generic_param_in_scope(&self, start_block: usize, name: &str) -> bool {
        let mut cur = Some(start_block);
        while let Some(bid) = cur {
            let Some(blk) = self.blocks_by_id.get_last(&bid) else {
                break;
            };
            if let Some(ref ckey) = blk.owner_callable_key {
                if let Some(sym) = self.sym_by_key.get_last(ckey.as_str()) {
                    if sym.generic_param_names.iter().any(|g| g == name) {
                        return true;
                    }
                }
            }
            if let Some(ref tkey) = blk.owner_type_key {
                if let Some(sym) = self.sym_by_key.get_last(tkey.as_str()) {
                    if sym.generic_param_names.iter().any(|g| g == name) {
                        return true;
                    }
                }
            }
            cur = blk.parent_id;
        }
        false
    }
}

fn source_node_fields<'a>(
    ext: &'a SwiftFileExtraction,
    symbol: &'a crate::swift_lang::SwiftSymbol,
    fingerprint: Option<&'a str>,
) -> crate::compact_ir::CompactNodeFields<'a> {
    crate::compact_ir::CompactNodeFields {
        canonical_key: &symbol.key,
        module_name: &ext.module_name,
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

fn declaration_nodes(ext: &SwiftFileExtraction) -> impl Iterator<Item = SwIrNodeDto> + '_ {
    ext.symbols.iter().map(|symbol| {
        let fingerprint = symbol.fingerprint.as_ref().map(Fingerprint::as_storage_string);
        let node = source_node_fields(ext, symbol, fingerprint.as_deref());
        SwIrNodeDto {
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
            is_ordinal: node.identity_stability == IrIdentityStability::SnapshotOrdinalOnly,
            has_parse_error: node.has_parse_error,
            resolution_fp: node.resolution_fp.to_owned(),
            ast_v2_fp: fingerprint,
        }
    })
}

fn resolve_file(ext: &SwiftFileExtraction) -> FileResolutionOutput {
    let resolved = resolve_file_with_admission(ext, true, None).expect("unmetered Swift resolution");
    FileResolutionOutput {
        nodes: resolved.nodes,
        edges: resolved.edges.into_unmetered_rows(),
        unresolved: resolved.unresolved.into_unmetered_rows(),
        file_deps: resolved.file_deps,
        waiter_keys: resolved.waiter_keys,
        summary: resolved.summary,
        file_resolution_fp: resolved.file_resolution_fp,
        resolution_fp: resolved.resolution_fp,
    }
}

type CompactSwiftResolution = FileResolutionOutput<ResolverVec<PartitionEdge>, ResolverVec<UnresolvedReference>>;

fn resolve_file_with_admission(
    ext: &SwiftFileExtraction,
    emit_declarations: bool,
    mut governor: Option<&mut ResourceGovernor>,
) -> Result<CompactSwiftResolution, ResourceBudgetError> {
    let order_governor = governor.as_deref().filter(|gov| gov.uses_exact_vec_layouts()).cloned();
    let mut edges = ResolverVec::new(governor.as_deref_mut(), "resolver-edges")?;
    let mut unresolved = ResolverVec::new(governor, "resolver-unresolved")?;
    let file_deps = BTreeSet::new();
    let waiter_keys = BTreeSet::new();

    for imp in &ext.imports {

        unresolved.try_push(UnresolvedReference {
            file: ext.rel_path.clone(),
            enclosing_symbol: None,
            line: imp.line,
            kind: UnresolvedRefKind::Import,
            raw_target: imp.raw_module.clone(),
            reason: UnresolvedRefReason::ExternalOrMissingModule,
        })?;
    }

    let scope = FileScope::new(ext, order_governor.as_ref())?;
    let mut resolved_superclass_by_sub = SwiftSuperclassRows(SwiftScopeRows::new(
        order_governor.as_ref(), ext.inheritance_entries.len(), "swift-resolver-superclass-rows",
    )?);

    if ext.parse_status != SwiftParseStatus::Failed {
        for inh in &ext.inheritance_entries {
            resolve_inheritance_entry(inh, &scope, &mut edges, &mut unresolved, &mut resolved_superclass_by_sub)?;

        }
        for call in &ext.call_sites {
            resolve_call_site(call, &scope, &resolved_superclass_by_sub, &mut edges, &mut unresolved)?;

        }
    }

    let nodes = if emit_declarations { declaration_nodes(ext).collect() } else { Vec::new() };

    let completeness = if !unresolved.is_empty()
        || ext.parse_error_count > 0
        || ext.file_has_unclosed_cfg
        || ext.parse_status != SwiftParseStatus::Ok
    {
        IrResolutionCompleteness::ConservativeApproximate
    } else {
        IrResolutionCompleteness::Complete
    };

    unresolved.sort_and_dedup();
    let file_resolution_fp = compute_file_res_fp(
        ext, &edges, &unresolved, completeness, order_governor.as_ref(),
    )?;
    let resolution_fp = file_resolution_fp.clone();

    let (sym_res, call_graph) = if ext.parse_status == SwiftParseStatus::Failed {
        ("unavailable", "unavailable")
    } else {
        ("ast_v2_local", "swift_ast_v2_same_file")
    };

    let summary = FileIrSummary {
        rel_path: ext.rel_path.clone(),
        module_name: ext.module_name.clone(),
        content_blake3: ext.body_fp.clone(),
        body_fp: ext.body_fp.clone(),
        resolution_fp: resolution_fp.clone(),
        resolution_completeness: completeness,
        has_wildcard_import: ext.has_wildcard_import,
        parse_error_count: ext.parse_error_count,
        capability: FileCapability {
            language: "swift".to_string(),
            analysis_tier: 1,
            parse_status: ext.parse_status.as_str().to_string(),
            symbol_resolution: sym_res.to_string(),
            call_graph: call_graph.to_string(),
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

fn resolve_inheritance_entry<'a>(
    inh: &'a SwiftInheritanceEntry,
    scope: &FileScope<'a>,
    edges: &mut ResolverVec<PartitionEdge>,
    unresolved: &mut ResolverVec<UnresolvedReference>,
    resolved_superclass_by_sub: &mut SwiftSuperclassRows<'a>,
) -> Result<(), ResourceBudgetError> {
    let push_unres = |reason: UnresolvedRefReason, unresolved: &mut ResolverVec<UnresolvedReference>| {
        unresolved.try_push(UnresolvedReference {
            file: scope.ext.rel_path.clone(),
            enclosing_symbol: Some(inh.owner_key.clone()),
            line: inh.line,
            kind: UnresolvedRefKind::Inheritance,
            raw_target: inh.raw_target.clone(),
            reason,
        })
    };

    if inh.cfg_guarded || scope.ext.file_has_unclosed_cfg {
        push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved)?;
        return Ok(());
    }
    if !scope.ext.imports.is_empty() {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "imports present in same-file Swift unit".to_string(),
            },
            unresolved,
        )?;
        return Ok(());
    }
    let Some(cands) = scope.top_types_by_name.get(inh.raw_target.as_str()) else {
        push_unres(UnresolvedRefReason::UnboundName, unresolved)?;
        return Ok(());
    };
    if cands.len() > 1 {
        let mut keys = scope.candidate_keys(cands.iter().map(|c| c.key.as_str()))?;
        keys.sort_unstable();
        push_unres(
            UnresolvedRefReason::AmbiguousTarget { candidates: keys.rows },
            unresolved,
        )?;
        return Ok(());
    }
    let target = cands[0];
    if target.cfg_guarded {
        push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved)?;
        return Ok(());
    }
    if !target.effective_file_local {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "declaration lacks file-local private/fileprivate scope proof".to_string(),
            },
            unresolved,
        )?;
        return Ok(());
    }
    if target.identity_stability == IrIdentityStability::SnapshotOrdinalOnly {
        push_unres(
            UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                candidates: vec![target.key.clone()],
            },
            unresolved,
        )?;
        return Ok(());
    }

    let prov = match (inh.owner_kind.as_str(), target.kind.as_str()) {
        ("protocol", "protocol") => EdgeProvenanceKind::InterfaceExtends,
        ("class", "class") => {
            resolved_superclass_by_sub.insert(&inh.owner_key, target);
            EdgeProvenanceKind::ExplicitClassBase
        }
        ("class", "protocol") => EdgeProvenanceKind::ImplementsInterface,
        _ => {
            push_unres(UnresolvedRefReason::UnboundName, unresolved)?;
            return Ok(());
        }
    };

    edges.try_push(PartitionEdge::new(
        inh.owner_key.clone(),
        target.key.clone(),
        RelationKind::Inherits,
        prov,
        scope.ext.rel_path.clone(),
        inh.line,
        vec![format!("SW-S8:{}:{}", inh.owner_kind, inh.raw_target)],
    ))?;
    Ok(())
}

fn resolve_call_site<'a>(
    call: &SwiftCallSite,
    scope: &FileScope<'a>,
    resolved_superclass_by_sub: &SwiftSuperclassRows<'a>,
    edges: &mut ResolverVec<PartitionEdge>,
    unresolved: &mut ResolverVec<UnresolvedReference>,
) -> Result<(), ResourceBudgetError> {
    let push_unres = |reason: UnresolvedRefReason, unresolved: &mut ResolverVec<UnresolvedReference>| {
        unresolved.try_push(UnresolvedReference {
            file: scope.ext.rel_path.clone(),
            enclosing_symbol: Some(call.enclosing_symbol.clone()),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_target.clone(),
            reason,
        })
    };

    // S2 + argument structure fail-closed gate BEFORE any candidate lookup or selection.
    if call.has_trailing_closure || call.has_unsupported_args {
        if call.cfg_guarded || scope.ext.file_has_unclosed_cfg {
            push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved)?;
        } else {
            push_unres(UnresolvedRefReason::UnboundName, unresolved)?;
        }
        return Ok(());
    }

    match &call.form {
        SwiftCallForm::DirectUnqualified { callee_name } => {
            resolve_direct_unqualified(call, callee_name, scope, edges, unresolved)?;
        }
        SwiftCallForm::TypeOrModuleQualified {
            qualifier,
            member_name,
        } => {
            resolve_type_qualified(call, qualifier, member_name, scope, edges, unresolved)?;
        }
        SwiftCallForm::SelfMethod { member_name } => {
            resolve_self_method(call, member_name, scope, edges, unresolved)?;
        }
        SwiftCallForm::SuperMethod { member_name } => {
            resolve_super_method(
                call,
                member_name,
                scope,
                resolved_superclass_by_sub,
                edges,
                unresolved,
            )?;
        }
        SwiftCallForm::SelfInit | SwiftCallForm::SuperInit => {
            push_unres(UnresolvedRefReason::UnboundName, unresolved)?;
        }
        SwiftCallForm::DynamicMember { .. } => {
            push_unres(UnresolvedRefReason::DynamicReceiver, unresolved)?;
        }
    }
    Ok(())
}

fn resolve_direct_unqualified(
    call: &SwiftCallSite,
    callee_name: &str,
    scope: &FileScope<'_>,
    edges: &mut ResolverVec<PartitionEdge>,
    unresolved: &mut ResolverVec<UnresolvedReference>,
) -> Result<(), ResourceBudgetError> {
    let push_unres = |reason: UnresolvedRefReason, unresolved: &mut ResolverVec<UnresolvedReference>| {
        unresolved.try_push(UnresolvedReference {
            file: scope.ext.rel_path.clone(),
            enclosing_symbol: Some(call.enclosing_symbol.clone()),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_target.clone(),
            reason,
        })
    };

    // Walk ONLY the enclosing callable's lexical blocks (`blk.in_callable_scope == true`)
    // for Form B nested func OR local binding / unmodeled-binding shadowing (`S3` + `S4`).
    let mut cur_bid = Some(call.block_id);
    while let Some(bid) = cur_bid {
        let Some(blk) = scope.blocks_by_id.get_last(&bid) else {
            break;
        };
        if !blk.in_callable_scope {
            break;
        }
        if blk
            .unmodeled_binding_after_byte
            .is_some_and(|off| off <= call.byte_offset)
        {
            push_unres(UnresolvedRefReason::DynamicCallee, unresolved)?;
            return Ok(());
        }
        if let Some(list) = scope.bindings_by_block.get(&bid) {
            if list
                .iter()
                .any(|b| b.name == callee_name && b.decl_start_byte < call.byte_offset)
            {
                push_unres(UnresolvedRefReason::DynamicCallee, unresolved)?;
                return Ok(());
            }
        }
        if let Some(nested) = scope.nested_funcs_by_block_name.get(&(bid, callee_name)) {
            if nested.iter().all(|symbol| symbol.header_start_byte < call.byte_offset) {
                resolve_callable_candidates(
                    call, nested, EdgeProvenanceKind::LexicalDirectCall,
                    false, // Form B is already lexically owned by same callable
                    scope, edges, unresolved, "SW-S1b",
                )?;
            } else {
                push_unres(UnresolvedRefReason::UnboundName, unresolved)?;
            }
            return Ok(());
        }
        cur_bid = blk.parent_id;
    }

    // S4: Unqualified calls inside a nominal type or extension MUST NOT fall back to
    // top-level file targets when member lookup is unproved.
    if call.enclosing_type_key.is_some() {
        if call.cfg_guarded || scope.ext.file_has_unclosed_cfg {
            push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved)?;
        } else {
            push_unres(UnresolvedRefReason::DynamicReceiver, unresolved)?;
        }
        return Ok(());
    }

    // Check top-level variable shadowing in file
    if scope.top_vars_by_name.get(callee_name).is_some() {
        push_unres(UnresolvedRefReason::DynamicCallee, unresolved)?;
        return Ok(());
    }

    // SW-S6 nominal primary initializer call: `TypeName(args...)`
    if let Some(type_cands) = scope.top_types_by_name.get(callee_name) {
        resolve_nominal_initializer(call, type_cands, scope, edges, unresolved)?;
        return Ok(());
    }

    // SW-S1 Form A top-level file-local `private`/`fileprivate` function
    let Some(func_cands) = scope.top_funcs_by_name.get(callee_name) else {
        push_unres(UnresolvedRefReason::UnboundName, unresolved)?;
        return Ok(());
    };
    resolve_callable_candidates(
        call,
        func_cands,
        EdgeProvenanceKind::LexicalDirectCall,
        true,
        scope,
        edges,
        unresolved,
        "SW-S1a",
    )?;
    Ok(())
}

fn resolve_nominal_initializer(
    call: &SwiftCallSite,
    type_cands: &[&SwiftSymbol],
    scope: &FileScope<'_>,
    edges: &mut ResolverVec<PartitionEdge>,
    unresolved: &mut ResolverVec<UnresolvedReference>,
) -> Result<(), ResourceBudgetError> {
    let push_unres = |reason: UnresolvedRefReason, unresolved: &mut ResolverVec<UnresolvedReference>| {
        unresolved.try_push(UnresolvedReference {
            file: scope.ext.rel_path.clone(),
            enclosing_symbol: Some(call.enclosing_symbol.clone()),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_target.clone(),
            reason,
        })
    };

    if call.cfg_guarded || scope.ext.file_has_unclosed_cfg {
        push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved)?;
        return Ok(());
    }
    if !scope.ext.imports.is_empty() {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "imports present in same-file Swift unit".to_string(),
            },
            unresolved,
        )?;
        return Ok(());
    }
    if type_cands.len() > 1 {
        let mut keys = scope.candidate_keys(type_cands.iter().map(|t| t.key.as_str()))?;
        keys.sort_unstable();
        push_unres(UnresolvedRefReason::AmbiguousTarget { candidates: keys.rows }, unresolved)?;
        return Ok(());
    }
    let ty = type_cands[0];
    if !matches!(ty.kind.as_str(), "struct" | "class") {
        push_unres(UnresolvedRefReason::UnboundName, unresolved)?;
        return Ok(());
    }
    if ty.cfg_guarded {
        push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved)?;
        return Ok(());
    }
    if ty.is_generic || ty.enclosing_is_generic {
        push_unres(UnresolvedRefReason::UnboundName, unresolved)?;
        return Ok(());
    }
    if !ty.effective_file_local {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "declaration lacks file-local private/fileprivate scope proof".to_string(),
            },
            unresolved,
        )?;
        return Ok(());
    }
    if scope.ext.local_extension_targets.contains(ty.name.as_str()) {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "local extension present on Swift type".to_string(),
            },
            unresolved,
        )?;
        return Ok(());
    }

    let Some(inits) = scope.inits_by_owner.get(ty.key.as_str()) else {
        // SW-S6 rule: never synthesize memberwise struct init!
        push_unres(UnresolvedRefReason::UnboundName, unresolved)?;
        return Ok(());
    };

    let mut matched = SwiftScopeRows::new(scope.governor.as_ref(), inits.len(), "swift-resolver-applicable")?;
    let mut unknowns = SwiftScopeRows::new(scope.governor.as_ref(), inits.len(), "swift-resolver-uncertain")?;
    for &init_sym in inits {
        if init_sym.visibility == SwiftVisibility::Private
            && call.enclosing_type_key.as_deref() != Some(ty.key.as_str())
        {
            continue;
        }
        let is_failable = init_sym
            .full_sig
            .as_deref()
            .is_some_and(|s| s.starts_with("init?|") || s.starts_with("init!|"));
        match classify_callable_applicability(init_sym, call, scope) {
            CandidateApplicability::ProvenInapplicable => {}
            CandidateApplicability::ProvenApplicable => {
                if is_failable {
                    unknowns.push((init_sym, UnresolvedRefReason::UnboundName));
                } else {
                    matched.push(init_sym);
                }
            }
            CandidateApplicability::UnknownOrUnsupported(reason) => {
                unknowns.push((init_sym, reason));
            }
        }
    }

    emit_3state_resolution_outcome(
        call,
        &matched,
        &unknowns,
        EdgeProvenanceKind::LexicalDirectCall,
        scope,
        edges,
        unresolved,
        "SW-S6",
    )?;
    Ok(())
}

fn resolve_type_qualified(
    call: &SwiftCallSite,
    qualifier: &str,
    member_name: &str,
    scope: &FileScope<'_>,
    edges: &mut ResolverVec<PartitionEdge>,
    unresolved: &mut ResolverVec<UnresolvedReference>,
) -> Result<(), ResourceBudgetError> {
    let push_unres = |reason: UnresolvedRefReason, unresolved: &mut ResolverVec<UnresolvedReference>| {
        unresolved.try_push(UnresolvedReference {
            file: scope.ext.rel_path.clone(),
            enclosing_symbol: Some(call.enclosing_symbol.clone()),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_target.clone(),
            reason,
        })
    };

    // Instance variables/parameters (`t.inst()`, `a.work()`) defer (`SW-S2` / `SW-S7`) -> DynamicReceiver
    if scope.has_local_binding_in_chain(call.block_id, None, qualifier, call.byte_offset)
        || scope.top_vars_by_name.get(qualifier).is_some()
    {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved)?;
        return Ok(());
    }

    if call.cfg_guarded || scope.ext.file_has_unclosed_cfg {
        push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved)?;
        return Ok(());
    }

    let Some(type_cands) = scope.top_types_by_name.get(qualifier) else {
        push_unres(UnresolvedRefReason::UnboundName, unresolved)?;
        return Ok(());
    };
    if !scope.ext.imports.is_empty() {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "imports present in same-file Swift unit".to_string(),
            },
            unresolved,
        )?;
        return Ok(());
    }
    if type_cands.len() > 1 {
        let mut keys = scope.candidate_keys(type_cands.iter().map(|t| t.key.as_str()))?;
        keys.sort_unstable();
        push_unres(UnresolvedRefReason::AmbiguousTarget { candidates: keys.rows }, unresolved)?;
        return Ok(());
    }
    let ty = type_cands[0];
    if !matches!(ty.kind.as_str(), "struct" | "enum" | "class") {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved)?;
        return Ok(());
    }
    if ty.cfg_guarded {
        push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved)?;
        return Ok(());
    }
    if ty.is_generic || ty.enclosing_is_generic {
        push_unres(UnresolvedRefReason::UnboundName, unresolved)?;
        return Ok(());
    }
    if !ty.effective_file_local {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "declaration lacks file-local private/fileprivate scope proof".to_string(),
            },
            unresolved,
        )?;
        return Ok(());
    }
    if scope.ext.local_extension_targets.contains(ty.name.as_str()) {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "local extension present on Swift type".to_string(),
            },
            unresolved,
        )?;
        return Ok(());
    }

    let Some(methods) = scope
        .methods_by_owner_name
        .get(&(ty.key.as_str(), member_name))
    else {
        push_unres(UnresolvedRefReason::UnboundName, unresolved)?;
        return Ok(());
    };

    let mut matched = SwiftScopeRows::new(scope.governor.as_ref(), methods.len(), "swift-resolver-applicable")?;
    let mut unknowns = SwiftScopeRows::new(scope.governor.as_ref(), methods.len(), "swift-resolver-uncertain")?;
    for &m in methods {
        match m.dispatch {
            Some(SwiftCallableDispatch::StaticMethod)
            | Some(SwiftCallableDispatch::FinalClassMethod)
            | Some(SwiftCallableDispatch::ClassMethod) => {}
            _ => continue,
        }
        if m.visibility == SwiftVisibility::Private
            && call.enclosing_type_key.as_deref() != Some(ty.key.as_str())
        {
            continue;
        }
        let is_bare_class = m.dispatch == Some(SwiftCallableDispatch::ClassMethod);
        match classify_callable_applicability(m, call, scope) {
            CandidateApplicability::ProvenInapplicable => {}
            CandidateApplicability::ProvenApplicable => {
                if is_bare_class {
                    unknowns.push((m, UnresolvedRefReason::DynamicCallee));
                } else {
                    matched.push(m);
                }
            }
            CandidateApplicability::UnknownOrUnsupported(reason) => {
                if is_bare_class && !matches!(reason, UnresolvedRefReason::MacroOrCfgUnsupported) {
                    unknowns.push((m, UnresolvedRefReason::DynamicCallee));
                } else {
                    unknowns.push((m, reason));
                }
            }
        }
    }

    emit_3state_resolution_outcome(
        call,
        &matched,
        &unknowns,
        EdgeProvenanceKind::ModuleQualifiedCall,
        scope,
        edges,
        unresolved,
        "SW-S3",
    )?;
    Ok(())
}

fn resolve_self_method(
    call: &SwiftCallSite,
    member_name: &str,
    scope: &FileScope<'_>,
    edges: &mut ResolverVec<PartitionEdge>,
    unresolved: &mut ResolverVec<UnresolvedReference>,
) -> Result<(), ResourceBudgetError> {
    let push_unres = |reason: UnresolvedRefReason, unresolved: &mut ResolverVec<UnresolvedReference>| {
        unresolved.try_push(UnresolvedReference {
            file: scope.ext.rel_path.clone(),
            enclosing_symbol: Some(call.enclosing_symbol.clone()),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_target.clone(),
            reason,
        })
    };

    if call.cfg_guarded || scope.ext.file_has_unclosed_cfg {
        push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved)?;
        return Ok(());
    }
    let Some(ref owner_key) = call.enclosing_type_key else {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved)?;
        return Ok(());
    };
    let Some(&owner_ty) = scope.sym_by_key.get_last(owner_key.as_str()) else {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved)?;
        return Ok(());
    };
    if !matches!(owner_ty.kind.as_str(), "struct" | "enum" | "class") {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved)?;
        return Ok(());
    }
    // S3 + S5: reject rebound `self` (e.g. `[weak self]`) or non-instance enclosing contexts (`static`/`class`).
    if scope.has_local_binding_in_chain(call.block_id, None, "self", call.byte_offset) {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved)?;
        return Ok(());
    }
    let Some(encl_member) = scope.enclosing_type_member_callable(call) else {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved)?;
        return Ok(());
    };
    if !matches!(
        encl_member.dispatch,
        Some(SwiftCallableDispatch::NormalMethod)
            | Some(SwiftCallableDispatch::FinalMethod)
            | Some(SwiftCallableDispatch::Constructor)
    ) {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved)?;
        return Ok(());
    }
    if !scope.ext.imports.is_empty() {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "imports present in same-file Swift unit".to_string(),
            },
            unresolved,
        )?;
        return Ok(());
    }
    if !owner_ty.effective_file_local {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "declaration lacks file-local private/fileprivate scope proof".to_string(),
            },
            unresolved,
        )?;
        return Ok(());
    }
    if scope
        .ext
        .local_extension_targets
        .contains(owner_ty.name.as_str())
    {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "local extension present on Swift type".to_string(),
            },
            unresolved,
        )?;
        return Ok(());
    }

    let Some(methods) = scope
        .methods_by_owner_name
        .get(&(owner_ty.key.as_str(), member_name))
    else {
        push_unres(UnresolvedRefReason::UnboundName, unresolved)?;
        return Ok(());
    };

    let mut matched = SwiftScopeRows::new(scope.governor.as_ref(), methods.len(), "swift-resolver-applicable")?;
    let mut unknowns = SwiftScopeRows::new(scope.governor.as_ref(), methods.len(), "swift-resolver-uncertain")?;
    for &m in methods {
        if !matches!(
            m.dispatch,
            Some(SwiftCallableDispatch::NormalMethod) | Some(SwiftCallableDispatch::FinalMethod)
        ) {
            continue;
        }
        let non_virtual = owner_ty.is_final_type
            || m.dispatch == Some(SwiftCallableDispatch::FinalMethod)
            || m.visibility == SwiftVisibility::Private;
        match classify_callable_applicability(m, call, scope) {
            CandidateApplicability::ProvenInapplicable => {}
            CandidateApplicability::ProvenApplicable => {
                if !non_virtual {
                    unknowns.push((m, UnresolvedRefReason::DynamicReceiver));
                } else {
                    matched.push(m);
                }
            }
            CandidateApplicability::UnknownOrUnsupported(reason) => {
                if !non_virtual && !matches!(reason, UnresolvedRefReason::MacroOrCfgUnsupported) {
                    unknowns.push((m, UnresolvedRefReason::DynamicReceiver));
                } else {
                    unknowns.push((m, reason));
                }
            }
        }
    }

    emit_3state_resolution_outcome(
        call,
        &matched,
        &unknowns,
        EdgeProvenanceKind::SelfDirectMethodCall,
        scope,
        edges,
        unresolved,
        "SW-S4",
    )?;
    Ok(())
}

fn resolve_super_method<'a>(
    call: &SwiftCallSite,
    member_name: &str,
    scope: &FileScope<'a>,
    resolved_superclass_by_sub: &SwiftSuperclassRows<'a>,
    edges: &mut ResolverVec<PartitionEdge>,
    unresolved: &mut ResolverVec<UnresolvedReference>,
) -> Result<(), ResourceBudgetError> {
    let push_unres = |reason: UnresolvedRefReason, unresolved: &mut ResolverVec<UnresolvedReference>| {
        unresolved.try_push(UnresolvedReference {
            file: scope.ext.rel_path.clone(),
            enclosing_symbol: Some(call.enclosing_symbol.clone()),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_target.clone(),
            reason,
        })
    };

    if call.cfg_guarded || scope.ext.file_has_unclosed_cfg {
        push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved)?;
        return Ok(());
    }
    let Some(ref sub_key) = call.enclosing_type_key else {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved)?;
        return Ok(());
    };
    // S3 + S5: reject rebound `self` or `super.m()` inside `static`/`class`/`final class` callable contexts.
    if scope.has_local_binding_in_chain(call.block_id, None, "self", call.byte_offset) {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved)?;
        return Ok(());
    }
    let Some(encl_member) = scope.enclosing_type_member_callable(call) else {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved)?;
        return Ok(());
    };
    if !matches!(
        encl_member.dispatch,
        Some(SwiftCallableDispatch::NormalMethod)
            | Some(SwiftCallableDispatch::FinalMethod)
            | Some(SwiftCallableDispatch::Constructor)
    ) {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved)?;
        return Ok(());
    }
    let Some(super_ty) = resolved_superclass_by_sub.get(sub_key.as_str()) else {
        push_unres(UnresolvedRefReason::UnboundName, unresolved)?;
        return Ok(());
    };
    if !scope.ext.imports.is_empty() {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "imports present in same-file Swift unit".to_string(),
            },
            unresolved,
        )?;
        return Ok(());
    }
    if !super_ty.effective_file_local {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "declaration lacks file-local private/fileprivate scope proof".to_string(),
            },
            unresolved,
        )?;
        return Ok(());
    }
    if scope
        .ext
        .local_extension_targets
        .contains(super_ty.name.as_str())
    {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "local extension present on Swift type".to_string(),
            },
            unresolved,
        )?;
        return Ok(());
    }

    let Some(methods) = scope
        .methods_by_owner_name
        .get(&(super_ty.key.as_str(), member_name))
    else {
        push_unres(UnresolvedRefReason::UnboundName, unresolved)?;
        return Ok(());
    };

    let mut matched = SwiftScopeRows::new(scope.governor.as_ref(), methods.len(), "swift-resolver-applicable")?;
    let mut unknowns = SwiftScopeRows::new(scope.governor.as_ref(), methods.len(), "swift-resolver-uncertain")?;
    for &m in methods {
        if !matches!(
            m.dispatch,
            Some(SwiftCallableDispatch::NormalMethod) | Some(SwiftCallableDispatch::FinalMethod)
        ) {
            continue;
        }
        // Private member barrier on Super fails closed with UnboundName (`SW-C12d`)
        if m.visibility == SwiftVisibility::Private {
            continue;
        }
        match classify_callable_applicability(m, call, scope) {
            CandidateApplicability::ProvenInapplicable => {}
            CandidateApplicability::ProvenApplicable => matched.push(m),
            CandidateApplicability::UnknownOrUnsupported(reason) => unknowns.push((m, reason)),
        }
    }

    emit_3state_resolution_outcome(
        call,
        &matched,
        &unknowns,
        EdgeProvenanceKind::SuperMethodDispatch,
        scope,
        edges,
        unresolved,
        "SW-S5a",
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn resolve_callable_candidates(
    call: &SwiftCallSite,
    cands: &[&SwiftSymbol],
    provenance: EdgeProvenanceKind,
    require_file_local: bool,
    scope: &FileScope<'_>,
    edges: &mut ResolverVec<PartitionEdge>,
    unresolved: &mut ResolverVec<UnresolvedReference>,
    tag: &'static str,
) -> Result<(), ResourceBudgetError> {
    let push_unres = |reason: UnresolvedRefReason, unresolved: &mut ResolverVec<UnresolvedReference>| {
        unresolved.try_push(UnresolvedReference {
            file: scope.ext.rel_path.clone(),
            enclosing_symbol: Some(call.enclosing_symbol.clone()),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_target.clone(),
            reason,
        })
    };

    if call.cfg_guarded || scope.ext.file_has_unclosed_cfg {
        push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved)?;
        return Ok(());
    }
    if !scope.ext.imports.is_empty() {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "imports present in same-file Swift unit".to_string(),
            },
            unresolved,
        )?;
        return Ok(());
    }

    // 3-state applicability classification (`SW-C-R01`):
    // - `ProvenInapplicable` candidates are excluded cleanly without blocking siblings.
    // - `UnknownOrUnsupported` competing candidates in the winning scope ALWAYS block resolution.
    let mut matched = SwiftScopeRows::new(scope.governor.as_ref(), cands.len(), "swift-resolver-applicable")?;
    let mut unknowns = SwiftScopeRows::new(scope.governor.as_ref(), cands.len(), "swift-resolver-uncertain")?;
    for &c in cands {
        let non_file_local_reason = || UnresolvedRefReason::UnsupportedBuildConfig {
            detail: "declaration lacks file-local private/fileprivate scope proof".to_string(),
        };
        match classify_callable_applicability(c, call, scope) {
            CandidateApplicability::ProvenInapplicable => {}
            CandidateApplicability::ProvenApplicable => {
                if require_file_local && !c.effective_file_local {
                    unknowns.push((c, non_file_local_reason()));
                } else {
                    matched.push(c);
                }
            }
            CandidateApplicability::UnknownOrUnsupported(reason) => {
                if require_file_local
                    && !c.effective_file_local
                    && matches!(reason, UnresolvedRefReason::UnboundName)
                {
                    unknowns.push((c, non_file_local_reason()));
                } else {
                    unknowns.push((c, reason));
                }
            }
        }
    }

    emit_3state_resolution_outcome(call, &matched, &unknowns, provenance, scope, edges, unresolved, tag)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CandidateApplicability {
    ProvenApplicable,
    ProvenInapplicable,
    UnknownOrUnsupported(UnresolvedRefReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArgMatch {
    ProvenMatch,
    Unknown,
}

#[allow(clippy::too_many_arguments)]
fn emit_3state_resolution_outcome(
    call: &SwiftCallSite,
    matched: &[&SwiftSymbol],
    unknowns: &[(&SwiftSymbol, UnresolvedRefReason)],
    provenance: EdgeProvenanceKind,
    scope: &FileScope<'_>,
    edges: &mut ResolverVec<PartitionEdge>,
    unresolved: &mut ResolverVec<UnresolvedReference>,
    tag: &'static str,
) -> Result<(), ResourceBudgetError> {
    let push_unres = |reason: UnresolvedRefReason, unresolved: &mut ResolverVec<UnresolvedReference>| {
        unresolved.try_push(UnresolvedReference {
            file: scope.ext.rel_path.clone(),
            enclosing_symbol: Some(call.enclosing_symbol.clone()),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_target.clone(),
            reason,
        })
    };

    if unknowns
        .iter()
        .any(|(_, r)| matches!(r, UnresolvedRefReason::MacroOrCfgUnsupported))
    {
        push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved)?;
        return Ok(());
    }

    if matched.is_empty() && unknowns.is_empty() {
        push_unres(UnresolvedRefReason::UnboundName, unresolved)?;
        return Ok(());
    }

    if !unknowns.is_empty() {
        if let Some((_, reason)) = unknowns
            .iter()
            .find(|(_, r)| matches!(r, UnresolvedRefReason::UnsupportedBuildConfig { .. }))
        {
            push_unres(reason.clone(), unresolved)?;
            return Ok(());
        }
        if unknowns
            .iter()
            .any(|(_, r)| matches!(r, UnresolvedRefReason::DynamicCallee))
        {
            push_unres(UnresolvedRefReason::DynamicCallee, unresolved)?;
            return Ok(());
        }
        if unknowns
            .iter()
            .any(|(_, r)| matches!(r, UnresolvedRefReason::DynamicReceiver))
        {
            push_unres(UnresolvedRefReason::DynamicReceiver, unresolved)?;
            return Ok(());
        }
        const RESOURCE: &str = "swift-resolver-candidate-order";
        let count = crate::partition_driver::add_work(matched.len(), unknowns.len(), RESOURCE)?;
        let mut ordered = SwiftScopeRows::new(scope.governor.as_ref(), count, RESOURCE)?;
        ordered.rows.extend(
            matched.iter().map(|symbol| symbol.key.as_str())
            .chain(unknowns.iter().map(|(symbol, _)| symbol.key.as_str())),
        );
        ordered.sort_unstable();
        ordered.dedup();
        if ordered.len() >= 2 {
            let candidates = scope.candidate_keys(ordered.iter().copied())?;
            push_unres(
                UnresolvedRefReason::AmbiguousTarget {
                    candidates: candidates.rows,
                },
                unresolved,
            )?;
            return Ok(());
        }
        push_unres(unknowns[0].1.clone(), unresolved)?;
        return Ok(());
    }

    emit_callable_match_outcome(call, matched, provenance, scope, edges, unresolved, tag)?;
    Ok(())
}

fn emit_callable_match_outcome(
    call: &SwiftCallSite,
    matched: &[&SwiftSymbol],
    provenance: EdgeProvenanceKind,
    scope: &FileScope<'_>,
    edges: &mut ResolverVec<PartitionEdge>,
    unresolved: &mut ResolverVec<UnresolvedReference>,
    tag: &'static str,
) -> Result<(), ResourceBudgetError> {
    let push_unres = |reason: UnresolvedRefReason, unresolved: &mut ResolverVec<UnresolvedReference>| {
        unresolved.try_push(UnresolvedReference {
            file: scope.ext.rel_path.clone(),
            enclosing_symbol: Some(call.enclosing_symbol.clone()),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_target.clone(),
            reason,
        })
    };

    if matched.is_empty() {
        push_unres(UnresolvedRefReason::UnboundName, unresolved)?;
        return Ok(());
    }
    if matched.len() > 1 {
        let mut keys = scope.candidate_keys(matched.iter().map(|m| m.key.as_str()))?;
        keys.sort_unstable();
        push_unres(
            UnresolvedRefReason::AmbiguousTarget { candidates: keys.rows },
            unresolved,
        )?;
        return Ok(());
    }
    let target = matched[0];
    if target.identity_stability == IrIdentityStability::SnapshotOrdinalOnly {
        push_unres(
            UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                candidates: vec![target.key.clone()],
            },
            unresolved,
        )?;
        return Ok(());
    }
    edges.try_push(PartitionEdge::new(
        call.enclosing_symbol.clone(),
        target.key.clone(),
        RelationKind::Calls,
        provenance,
        scope.ext.rel_path.clone(),
        call.line,
        vec![format!("{tag}:{}", call.raw_target)],
    ))?;
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct CallerParamEntry<'a> {
    spec: &'a SwiftParamSpec,
    caller_sym: &'a SwiftSymbol,
    fn_block_id: usize,
    fn_header_start_byte: usize,
}

fn classify_callable_applicability(
    cand: &SwiftSymbol,
    call: &SwiftCallSite,
    scope: &FileScope<'_>,
) -> CandidateApplicability {
    if cand.cfg_guarded {
        return CandidateApplicability::UnknownOrUnsupported(
            UnresolvedRefReason::MacroOrCfgUnsupported,
        );
    }
    if cand.has_parse_error
        || cand.has_unparsed_or_pack_params
        || call.has_trailing_closure
        || call.has_unsupported_args
    {
        return CandidateApplicability::UnknownOrUnsupported(UnresolvedRefReason::UnboundName);
    }

    let args = &call.args;
    let has_default = cand.params.iter().any(|p| p.has_default);
    let has_variadic = cand.params.iter().any(|p| p.is_variadic);
    let min_args = cand
        .params
        .iter()
        .filter(|p| !p.has_default && !p.is_variadic)
        .count();
    let max_args = if has_variadic {
        None
    } else {
        Some(cand.params.len())
    };
    if args.len() < min_args || max_args.is_some_and(|m| args.len() > m) {
        return CandidateApplicability::ProvenInapplicable;
    }

    if !labels_match_feasibly(&cand.params, args, has_default, has_variadic) {
        return CandidateApplicability::ProvenInapplicable;
    }

    if has_default || has_variadic || cand.is_generic || cand.enclosing_is_generic {
        return CandidateApplicability::UnknownOrUnsupported(UnresolvedRefReason::UnboundName);
    }

    let mut saw_unknown = false;
    for (p, a) in cand.params.iter().zip(args.iter()) {
        if p.has_unsupported_modifier {
            saw_unknown = true;
            continue;
        }
        match arg_matches_param_type(&a.kind, &p.norm_type, cand, call, scope) {
            ArgMatch::ProvenMatch => {}
            ArgMatch::Unknown => saw_unknown = true,
        }
    }

    if saw_unknown {
        return CandidateApplicability::UnknownOrUnsupported(UnresolvedRefReason::UnboundName);
    }

    CandidateApplicability::ProvenApplicable
}

fn label_matches_param(arg_label: Option<&str>, param_external: &str) -> bool {
    if param_external == "_" {
        arg_label.is_none()
    } else {
        arg_label == Some(param_external)
    }
}

fn labels_match_feasibly(
    params: &[SwiftParamSpec],
    args: &[SwiftCallArg],
    has_default: bool,
    has_variadic: bool,
) -> bool {
    if !has_default && !has_variadic {
        return params.len() == args.len()
            && params
                .iter()
                .zip(args.iter())
                .all(|(p, a)| label_matches_param(a.label.as_deref(), &p.external_label));
    }

    let n = params.len();
    let m = args.len();
    let mut dp = vec![vec![false; m + 1]; n + 1];
    dp[n][m] = true;
    for i in (0..n).rev() {
        let p = &params[i];
        for j in (0..=m).rev() {
            if p.is_variadic {
                // Zero elements for variadic parameter
                let mut ok = dp[i + 1][j];
                // One or more elements: first takes param's external_label, rest are unlabeled
                if !ok && j < m && label_matches_param(args[j].label.as_deref(), &p.external_label) {
                    if dp[i + 1][j + 1] {
                        ok = true;
                    } else {
                        for k in (j + 1)..m {
                            if args[k].label.is_some() {
                                break;
                            }
                            if dp[i + 1][k + 1] {
                                ok = true;
                                break;
                            }
                        }
                    }
                }
                dp[i][j] = ok;
            } else {
                let mut ok = p.has_default && dp[i + 1][j];
                if !ok && j < m && label_matches_param(args[j].label.as_deref(), &p.external_label) {
                    ok = dp[i + 1][j + 1];
                }
                dp[i][j] = ok;
            }
        }
    }
    dp[0][0]
}

fn resolve_proved_file_local_nominal<'a>(
    norm_type: &str,
    cand: &SwiftSymbol,
    call: &SwiftCallSite,
    scope: &FileScope<'a>,
) -> Option<&'a str> {
    if !scope.ext.imports.is_empty()
        || scope.ext.typealias_names.contains(norm_type)
        || scope.ext.nested_type_names.contains(norm_type)
        || scope.ext.local_extension_targets.contains(norm_type)
        || cand.generic_param_names.iter().any(|g| g == norm_type)
        || scope.is_generic_param_in_scope(call.block_id, norm_type)
    {
        return None;
    }
    let cands = scope.top_types_by_name.get(norm_type)?;
    if cands.len() != 1 {
        return None;
    }
    let ty = cands[0];
    if !ty.effective_file_local || ty.is_generic || ty.enclosing_is_generic || ty.cfg_guarded {
        return None;
    }
    if matches!(ty.kind.as_str(), "struct" | "enum" | "class") {
        Some(ty.key.as_str())
    } else {
        None
    }
}

fn resolve_ident_param_entry<'a>(
    ident: &str,
    call: &SwiftCallSite,
    scope: &FileScope<'a>,
) -> Option<CallerParamEntry<'a>> {
    let mut next = Some(call.block_id);
    let entry = loop {
        let bid = next?;
        let block = scope.blocks_by_id.get_last(&bid)?;
        if let Some(sym) = block.owner_callable_key.as_deref().and_then(|key| scope.sym_by_key.get_last(key)) {
            if let Some(spec) = sym.params.iter().find(|param| param.internal_name.as_deref() == Some(ident)) {
                break CallerParamEntry {
                    spec, caller_sym: sym, fn_block_id: bid, fn_header_start_byte: sym.header_start_byte,
                };
            }
        }
        next = block.parent_id;
    };
    let mut cur = Some(call.block_id);
    while let Some(bid) = cur {
        if let Some(blk) = scope.blocks_by_id.get_last(&bid) {
            if blk
                .unmodeled_binding_after_byte
                .is_some_and(|off| off <= call.byte_offset)
            {
                return None;
            }
        }
        if let Some(list) = scope.bindings_by_block.get(&bid) {
            for b in list {
                if b.name == ident && b.decl_start_byte < call.byte_offset {
                    if bid == entry.fn_block_id && b.decl_start_byte == entry.fn_header_start_byte {
                        // Parameter binding itself
                        continue;
                    }
                    return None;
                }
            }
        }
        if bid == entry.fn_block_id {
            break;
        }
        cur = scope.blocks_by_id.get_last(&bid).and_then(|b| b.parent_id);
    }
    Some(entry)
}

fn arg_matches_param_type(
    kind: &SwiftArgKind,
    norm_type: &str,
    cand: &SwiftSymbol,
    call: &SwiftCallSite,
    scope: &FileScope<'_>,
) -> ArgMatch {
    match kind {
        // S1-B strict module-open primitive & literal soundness:
        // bare written primitives (`Int`, `Double`, `Bool`, `String`) and unproved qualified types
        // NEVER prove stdlib identity, and nominal types may conform to ExpressibleBy*Literal.
        SwiftArgKind::IntLiteral
        | SwiftArgKind::FloatLiteral
        | SwiftArgKind::StringLiteral
        | SwiftArgKind::BoolLiteral
        | SwiftArgKind::NilLiteral
        | SwiftArgKind::UnknownExpr => ArgMatch::Unknown,
        SwiftArgKind::IdentExpr(ident) => {
            let Some(entry) = resolve_ident_param_entry(ident, call, scope) else {
                return ArgMatch::Unknown;
            };
            if entry.spec.has_unsupported_modifier
                || entry.spec.is_variadic
                || entry.caller_sym.is_generic
                || entry.caller_sym.enclosing_is_generic
                || entry.spec.norm_type != norm_type
            {
                return ArgMatch::Unknown;
            }
            if resolve_proved_file_local_nominal(norm_type, cand, call, scope).is_some() {
                ArgMatch::ProvenMatch
            } else {
                ArgMatch::Unknown
            }
        }
    }
}

fn hash_fp_str(h: &mut blake3::Hasher, s: &str) {
    h.update(&(s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
}

fn hash_fp_opt_str(h: &mut blake3::Hasher, opt: Option<&str>) {
    match opt {
        Some(s) => {
            h.update(&[1u8]);
            hash_fp_str(h, s);
        }
        None => {
            h.update(&[0u8]);
        }
    }
}

fn hash_prov_kind(h: &mut blake3::Hasher, kind: EdgeProvenanceKind) {
    let tag: u8 = match kind {
        EdgeProvenanceKind::ExplicitImportModule => 0,
        EdgeProvenanceKind::ExplicitFromImportSymbol => 1,
        EdgeProvenanceKind::RelativeImportModule => 2,
        EdgeProvenanceKind::RelativeFromImportSymbol => 3,
        EdgeProvenanceKind::LexicalDirectCall => 4,
        EdgeProvenanceKind::ImportedDirectCall => 5,
        EdgeProvenanceKind::ModuleQualifiedCall => 6,
        EdgeProvenanceKind::SelfDirectMethodCall => 7,
        EdgeProvenanceKind::ExplicitClassBase => 8,
        EdgeProvenanceKind::LexicalSymbolReference => 9,
        EdgeProvenanceKind::ImportedSymbolReference => 10,
        EdgeProvenanceKind::DecoratorReference => 11,
        EdgeProvenanceKind::TypeAnnotationReference => 12,
        EdgeProvenanceKind::DocstringRationale => 13,
        EdgeProvenanceKind::ReExportChainImport => 14,
        EdgeProvenanceKind::WildcardImportResolution => 15,
        EdgeProvenanceKind::ConstructorBindingMethodDispatch => 16,
        EdgeProvenanceKind::TypeAnnotationMethodDispatch => 17,
        EdgeProvenanceKind::ReturnTypeMethodDispatch => 18,
        EdgeProvenanceKind::InferredReturnCalleeMethodDispatch => 19,
        EdgeProvenanceKind::InheritedMethodDispatch => 20,
        EdgeProvenanceKind::SuperMethodDispatch => 21,
        EdgeProvenanceKind::LocalCallableAlias => 22,
        EdgeProvenanceKind::OverloadImplementationDispatch => 23,
        EdgeProvenanceKind::EsNamedImport => 24,
        EdgeProvenanceKind::EsDefaultImport => 25,
        EdgeProvenanceKind::EsNamespaceImport => 26,
        EdgeProvenanceKind::EsSideEffectImport => 27,
        EdgeProvenanceKind::CommonJsStaticRequire => 28,
        EdgeProvenanceKind::TypeOnlyImport => 29,
        EdgeProvenanceKind::ImplementsInterface => 30,
        EdgeProvenanceKind::InterfaceExtends => 31,
        EdgeProvenanceKind::RustModDeclaration => 32,
        EdgeProvenanceKind::RustUseImport => 33,
        EdgeProvenanceKind::RustTraitImpl => 34,
        EdgeProvenanceKind::RustPathCall => 35,
        EdgeProvenanceKind::TsJsReExportChain => 36,
        EdgeProvenanceKind::TsJsWildcardImport => 37,
        EdgeProvenanceKind::RustPubUseReExport => 38,
        EdgeProvenanceKind::RustGlobUseImport => 39,
        EdgeProvenanceKind::RustTraitMethodDispatch => 40,
        EdgeProvenanceKind::RustTraitInterfaceDispatch => 41,
        EdgeProvenanceKind::RustMacroArgumentCall => 42,
    };
    h.update(&[tag]);
}

fn hash_unresolved_reason(h: &mut blake3::Hasher, reason: &UnresolvedRefReason) {
    match reason {
        UnresolvedRefReason::ExternalOrMissingModule => {
            h.update(&[0u8]);
        }
        UnresolvedRefReason::SymbolNotFoundInModule => {
            h.update(&[1u8]);
        }
        UnresolvedRefReason::UnboundName => {
            h.update(&[2u8]);
        }
        UnresolvedRefReason::DynamicReceiver => {
            h.update(&[3u8]);
        }
        UnresolvedRefReason::DynamicCallee => {
            h.update(&[4u8]);
        }
        UnresolvedRefReason::AmbiguousTarget { candidates } => {
            h.update(&[5u8]);
            h.update(&(candidates.len() as u64).to_le_bytes());
            for c in candidates {
                hash_fp_str(h, c);
            }
        }
        UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } => {
            h.update(&[6u8]);
            h.update(&(candidates.len() as u64).to_le_bytes());
            for c in candidates {
                hash_fp_str(h, c);
            }
        }
        UnresolvedRefReason::ParseErrorInSite => {
            h.update(&[7u8]);
        }
        UnresolvedRefReason::WildcardSourceUnavailable => {
            h.update(&[8u8]);
        }
        UnresolvedRefReason::ReExportCycle => {
            h.update(&[9u8]);
        }
        UnresolvedRefReason::DynamicImportOrRequire => {
            h.update(&[10u8]);
        }
        UnresolvedRefReason::UnsupportedBuildConfig { detail } => {
            h.update(&[11u8]);
            hash_fp_str(h, detail);
        }
        UnresolvedRefReason::MacroOrCfgUnsupported => {
            h.update(&[12u8]);
        }
        UnresolvedRefReason::UnrepresentableSymbolName => {
            h.update(&[13u8]);
        }
    }
}

fn with_fingerprint_order<T: Ord>(
    rows: impl ExactSizeIterator<Item = T>,
    governor: Option<&ResourceGovernor>,
    resource: &'static str,
    visit: impl FnOnce(&[T]),
) -> Result<(), ResourceBudgetError> {
    if let Some(governor) = governor {
        let mut order = governor.budgeted_vec_with_capacity(
            rows.len(), crate::resource::CapacityClass::TransientWorking, "compact-builder", resource,
        )?;
        for row in rows {
            order.try_push(row)?;
        }
        order.sort_unstable_by(Ord::cmp);
        visit(order.as_slice());
    } else {
        let mut order: Vec<_> = rows.collect();
        order.sort_unstable();
        visit(&order);
    }
    Ok(())
}

fn compute_file_res_fp(
    ext: &SwiftFileExtraction,
    edges: &[PartitionEdge],
    unresolved: &[UnresolvedReference],
    completeness: IrResolutionCompleteness,
    governor: Option<&ResourceGovernor>,
) -> Result<String, ResourceBudgetError> {
    // Exclude body_fp / ast_v2_fp to preserve body-only edit invariance (SW-M01 / SW-M08).
    let mut h = blake3::Hasher::new();
    h.update(b"swift-res-fp-v1\0");
    hash_fp_str(&mut h, &ext.rel_path);
    hash_fp_str(&mut h, ext.parse_status.as_str());
    h.update(&[match completeness {
        IrResolutionCompleteness::Complete => 0u8,
        IrResolutionCompleteness::ConservativeApproximate => 1u8,
    }]);

    let symbol_keys = ext.symbols.iter().map(|symbol| {
        (
            symbol.key.as_str(),
            u8::from(symbol.identity_stability == IrIdentityStability::SnapshotOrdinalOnly),
            u8::from(symbol.has_parse_error),
        )
    });
    with_fingerprint_order(symbol_keys, governor, "swift-fingerprint-nodes", |sorted| {
        h.update(&(sorted.len() as u64).to_le_bytes());
        for &(key, ordinal, parse_error) in sorted {
            hash_fp_str(&mut h, key);
            h.update(&[ordinal, parse_error]);
        }
    })?;

    with_fingerprint_order(edges.iter(), governor, "swift-fingerprint-edges", |sorted| {
        h.update(&(sorted.len() as u64).to_le_bytes());
        for e in sorted {
            hash_fp_str(&mut h, &e.src);
            hash_fp_str(&mut h, &e.dst);
            h.update(&[e.fields().relation as u8, e.fields().confidence as u8]);
            hash_prov_kind(&mut h, e.fields().kind);
            hash_fp_str(&mut h, &e.site_file);
            h.update(&e.site_line.to_le_bytes());
            h.update(&(e.evidence.len() as u64).to_le_bytes());
            for ev in &e.evidence {
                hash_fp_str(&mut h, ev);
            }
        }
    })?;

    h.update(&(unresolved.len() as u64).to_le_bytes());
    for u in unresolved {
        hash_fp_str(&mut h, &u.file);
        hash_fp_opt_str(&mut h, u.enclosing_symbol.as_deref());
        h.update(&u.line.to_le_bytes());
        h.update(&[match u.kind {
            UnresolvedRefKind::Import => 0u8,
            UnresolvedRefKind::Call => 1u8,
            UnresolvedRefKind::Inheritance => 2u8,
            UnresolvedRefKind::Reference => 3u8,
        }]);
        hash_fp_str(&mut h, &u.raw_target);
        hash_unresolved_reason(&mut h, &u.reason);
    }
    Ok(hex::encode(h.finalize().as_bytes()))
}

// ---------------------------------------------------------------------------
// SWIRV v1 Codec (`rkyv` 0.8 little-endian)
// ---------------------------------------------------------------------------

#[derive(rkyv::Archive, rkyv::Deserialize, rkyv::Serialize)]
struct SwParamDto {
    external_label: String,
    internal_name: Option<String>,
    norm_type: String,
    is_variadic: bool,
    has_default: bool,
    has_unsupported_modifier: bool,
}

#[derive(rkyv::Archive, rkyv::Deserialize, rkyv::Serialize)]
struct SwLocalBindingDto {
    block_id: u64,
    name: String,
    decl_start_byte: u64,
}

#[derive(rkyv::Archive, rkyv::Deserialize, rkyv::Serialize)]
struct SwBlockDto {
    id: u64,
    parent_id: Option<u64>,
    owner_callable_key: Option<String>,
    owner_type_key: Option<String>,
    start_byte: u64,
    end_byte: u64,
    in_callable_scope: bool,
    unmodeled_binding_after_byte: Option<u64>,
}

#[derive(rkyv::Archive, rkyv::Deserialize, rkyv::Serialize)]
struct SwInheritDto {
    owner_key: String,
    owner_kind: String,
    raw_target: String,
    line: u32,
    cfg_guarded: bool,
}

#[derive(rkyv::Archive, rkyv::Deserialize, rkyv::Serialize)]
struct SwImportDto {
    raw_module: String,
    line: u32,
}

#[derive(rkyv::Archive, rkyv::Deserialize, rkyv::Serialize)]
struct SwCallArgDto {
    label: Option<String>,
    kind_tag: u8,
    ident: String,
}

#[derive(rkyv::Archive, rkyv::Deserialize, rkyv::Serialize)]
struct SwCallSiteDto {
    form_tag: u8,
    a: String,
    b: String,
    raw_target: String,
    enclosing_symbol: String,
    enclosing_type_key: Option<String>,
    block_id: u64,
    byte_offset: u64,
    line: u32,
    args: Vec<SwCallArgDto>,
    cfg_guarded: bool,
    has_trailing_closure: bool,
    has_unsupported_args: bool,
}

#[derive(rkyv::Archive, rkyv::Deserialize, rkyv::Serialize)]
struct SwSymbolDto {
    key: String,
    container: Option<String>,
    name: String,
    qualified_name: String,
    kind: String,
    start_line: u32,
    end_line: u32,
    header_start_byte: u64,
    decl_end_byte: u64,
    stmt_end_byte: u64,
    name_start_byte: u64,
    name_end_byte: u64,
    body_start_byte: u64,
    body_end_byte: u64,
    visibility_tag: u8,
    effective_file_local: bool,
    is_final_type: bool,
    is_generic: bool,
    generic_param_names: Vec<String>,
    enclosing_is_generic: bool,
    has_unparsed_or_pack_params: bool,
    dispatch_tag: u8,
    params: Vec<SwParamDto>,
    full_sig: Option<String>,
    sig_hash: Option<String>,
    is_ordinal: bool,
    has_parse_error: bool,
    cfg_guarded: bool,
    enclosing_block_id: u64,
    owner_type_key: Option<String>,
    fingerprint: Option<String>,
}

#[derive(rkyv::Archive, rkyv::Deserialize, rkyv::Serialize)]
struct SwParsedDto {
    rel_path: String,
    module_name: String,
    is_admitted: bool,
    body_fp: String,
    ast_v2_fp: Option<String>,
    parse_status_tag: u8,
    parse_error_count: u32,
    has_wildcard_import: bool,
    file_has_unclosed_cfg: bool,
    imports: Vec<SwImportDto>,
    local_extension_targets: Vec<String>,
    typealias_names: Vec<String>,
    nested_type_names: Vec<String>,
    inheritance_entries: Vec<SwInheritDto>,
    symbols: Vec<SwSymbolDto>,
    blocks: Vec<SwBlockDto>,
    local_bindings: Vec<SwLocalBindingDto>,
    call_sites: Vec<SwCallSiteDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, rkyv::Archive, rkyv::Deserialize, rkyv::Serialize)]
struct SwIrNodeDto {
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
    is_ordinal: bool,
    has_parse_error: bool,
    ast_v2_fp: Option<String>,
    resolution_fp: String,
}

impl SwIrNodeDto {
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
            identity_stability: if self.is_ordinal {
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


#[derive(rkyv::Archive, rkyv::Deserialize, rkyv::Serialize)]
struct SwIrEdgeDto {
    src: String,
    dst: String,
    rel_tag: u8,
    prov_tag: u8,
    site_file: String,
    site_line: u32,
    evidence: Vec<String>,
}

#[derive(rkyv::Archive, rkyv::Deserialize, rkyv::Serialize)]
struct SwUnresDto {
    file: String,
    enclosing_symbol: Option<String>,
    line: u32,
    kind_tag: u8,
    raw_target: String,
    reason_tag: u8,
    detail: String,
    candidates: Vec<String>,
}

#[derive(rkyv::Archive, rkyv::Deserialize, rkyv::Serialize)]
struct SwResolvedDto {
    nodes: Vec<SwIrNodeDto>,
    edges: Vec<SwIrEdgeDto>,
    unresolved: Vec<SwUnresDto>,
    summary_module_name: String,
    summary_body_fp: String,
    summary_completeness_tag: u8,
    summary_has_wildcard: bool,
    summary_parse_err_cnt: u32,
    summary_parse_status: String,
    summary_sym_res: String,
    summary_call_graph: String,
    file_resolution_fp: String,
    resolution_fp: String,
    rejected_swift_paths: Vec<String>,
}

#[cfg(any(test, feature = "compact-test-support"))]
fn frame_sw_blob(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SW_HEADER_LEN + payload.len());
    out.extend_from_slice(SW_IR_CACHE_MAGIC);
    out.extend_from_slice(&SW_IR_CACHE_FORMAT_VER.to_le_bytes());
    out.extend_from_slice(&SWIFT_SEMANTICS_COMPAT_VER.to_le_bytes());
    out.extend_from_slice(&SWIFT_GRAMMAR_EPOCH.to_le_bytes());
    out.extend_from_slice(&SW_ADMISSION_POLICY_VER.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn inspect_sw_header(bytes: &[u8]) -> Result<(u32, u32, u32, u32), IrCacheError> {
    if bytes.len() < SW_HEADER_LEN || &bytes[..8] != SW_IR_CACHE_MAGIC {
        return Err(IrCacheError::Codec("invalid SWIRV magic/header".to_string()));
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

crate::ir_cache::budget_clone_struct!(SwIrNodeDto {
    canonical_key, file_path, module_name, container, name, qualified_name, kind, start_line, end_line,
    is_module, is_ordinal, has_parse_error, ast_v2_fp, resolution_fp,
});

fn sw_header() -> [u8; SW_HEADER_LEN] {
    let mut header = [0u8; SW_HEADER_LEN];
    header[..8].copy_from_slice(SW_IR_CACHE_MAGIC);
    header[8..12].copy_from_slice(&SW_IR_CACHE_FORMAT_VER.to_le_bytes());
    header[12..16].copy_from_slice(&SWIFT_SEMANTICS_COMPAT_VER.to_le_bytes());
    header[16..20].copy_from_slice(&SWIFT_GRAMMAR_EPOCH.to_le_bytes());
    header[20..24].copy_from_slice(&SW_ADMISSION_POLICY_VER.to_le_bytes());
    header
}

fn ext_to_dto_budgeted(bg: &mut CacheBudget<'_>, ext: &SwiftFileExtraction) -> CacheBudgetResult<SwParsedDto> {
    Ok(SwParsedDto {
        rel_path: ext.rel_path.budget_clone(bg)?,
        module_name: ext.module_name.budget_clone(bg)?,
        is_admitted: ext.is_admitted,
        body_fp: ext.body_fp.budget_clone(bg)?,
        ast_v2_fp: ext.ast_v2_fp.budget_clone(bg)?,
        parse_status_tag: match ext.parse_status {
            SwiftParseStatus::Ok => 0,
            SwiftParseStatus::PartialError => 1,
            SwiftParseStatus::Failed => 2,
        },
        parse_error_count: ext.parse_error_count,
        has_wildcard_import: ext.has_wildcard_import,
        file_has_unclosed_cfg: ext.file_has_unclosed_cfg,
        imports: bg.vec(ext.imports.iter(), |bg, i| Ok(SwImportDto {
                raw_module: i.raw_module.budget_clone(bg)?,
                line: i.line,
            }))?,
        local_extension_targets: bg.vec(ext.local_extension_targets.iter(), |bg, v| v.budget_clone(bg))?,
        typealias_names: bg.vec(ext.typealias_names.iter(), |bg, v| v.budget_clone(bg))?,
        nested_type_names: bg.vec(ext.nested_type_names.iter(), |bg, v| v.budget_clone(bg))?,
        inheritance_entries: bg.vec(ext.inheritance_entries.iter(), |bg, e| Ok(SwInheritDto {
                owner_key: e.owner_key.budget_clone(bg)?,
                owner_kind: e.owner_kind.budget_clone(bg)?,
                raw_target: e.raw_target.budget_clone(bg)?,
                line: e.line,
                cfg_guarded: e.cfg_guarded,
            }))?,
        symbols: bg.vec(ext.symbols.iter(), |bg, s| Ok(SwSymbolDto {
                key: s.key.budget_clone(bg)?,
                container: s.container.budget_clone(bg)?,
                name: s.name.budget_clone(bg)?,
                qualified_name: s.qualified_name.budget_clone(bg)?,
                kind: s.kind.budget_clone(bg)?,
                start_line: s.start_line,
                end_line: s.end_line,
                header_start_byte: s.header_start_byte as u64,
                decl_end_byte: s.decl_end_byte as u64,
                stmt_end_byte: s.stmt_end_byte as u64,
                name_start_byte: s.name_start_byte as u64,
                name_end_byte: s.name_end_byte as u64,
                body_start_byte: s.body_start_byte as u64,
                body_end_byte: s.body_end_byte as u64,
                visibility_tag: match s.visibility {
                    SwiftVisibility::DefaultInternal => 0,
                    SwiftVisibility::Private => 1,
                    SwiftVisibility::Fileprivate => 2,
                    SwiftVisibility::Public => 3,
                    SwiftVisibility::Open => 4,
                },
                effective_file_local: s.effective_file_local,
                is_final_type: s.is_final_type,
                is_generic: s.is_generic,
                generic_param_names: s.generic_param_names.budget_clone(bg)?,
                enclosing_is_generic: s.enclosing_is_generic,
                has_unparsed_or_pack_params: s.has_unparsed_or_pack_params,
                dispatch_tag: match s.dispatch {
                    None => 0,
                    Some(SwiftCallableDispatch::NormalMethod) => 1,
                    Some(SwiftCallableDispatch::FinalMethod) => 2,
                    Some(SwiftCallableDispatch::StaticMethod) => 3,
                    Some(SwiftCallableDispatch::ClassMethod) => 4,
                    Some(SwiftCallableDispatch::FinalClassMethod) => 5,
                    Some(SwiftCallableDispatch::FreeFunction) => 6,
                    Some(SwiftCallableDispatch::Constructor) => 7,
                },
                params: bg.vec(s.params.iter(), |bg, p| Ok(SwParamDto {
                        external_label: p.external_label.budget_clone(bg)?,
                        internal_name: p.internal_name.budget_clone(bg)?,
                        norm_type: p.norm_type.budget_clone(bg)?,
                        is_variadic: p.is_variadic,
                        has_default: p.has_default,
                        has_unsupported_modifier: p.has_unsupported_modifier,
                    }))?,
                full_sig: s.full_sig.budget_clone(bg)?,
                sig_hash: s.sig_hash.budget_clone(bg)?,
                is_ordinal: s.identity_stability == IrIdentityStability::SnapshotOrdinalOnly,
                has_parse_error: s.has_parse_error,
                cfg_guarded: s.cfg_guarded,
                enclosing_block_id: s.enclosing_block_id as u64,
                owner_type_key: s.owner_type_key.budget_clone(bg)?,
                fingerprint: s.fingerprint.as_ref().map(|v| bg.fingerprint_storage(v)).transpose()?,
            }))?,
        blocks: bg.vec(ext.blocks.iter(), |bg, b| Ok(SwBlockDto {
                id: b.id as u64,
                parent_id: b.parent_id.map(|v| v as u64),
                owner_callable_key: b.owner_callable_key.budget_clone(bg)?,
                owner_type_key: b.owner_type_key.budget_clone(bg)?,
                start_byte: b.start_byte as u64,
                end_byte: b.end_byte as u64,
                in_callable_scope: b.in_callable_scope,
                unmodeled_binding_after_byte: b.unmodeled_binding_after_byte.map(|v| v as u64),
            }))?,
        local_bindings: bg.vec(ext.local_bindings.iter(), |bg, lb| Ok(SwLocalBindingDto {
                block_id: lb.block_id as u64,
                name: lb.name.budget_clone(bg)?,
                decl_start_byte: lb.decl_start_byte as u64,
            }))?,
        call_sites: bg.vec(ext.call_sites.iter(), |bg, c| Ok({
                let (form_tag, a, b) = match &c.form {
                    SwiftCallForm::DirectUnqualified { callee_name } => {
                        (0, callee_name.budget_clone(bg)?, String::new())
                    }
                    SwiftCallForm::TypeOrModuleQualified {
                        qualifier,
                        member_name,
                    } => (1, qualifier.budget_clone(bg)?, member_name.budget_clone(bg)?),
                    SwiftCallForm::SelfMethod { member_name } => {
                        (2, member_name.budget_clone(bg)?, String::new())
                    }
                    SwiftCallForm::SuperMethod { member_name } => {
                        (3, member_name.budget_clone(bg)?, String::new())
                    }
                    SwiftCallForm::SelfInit => (4, String::new(), String::new()),
                    SwiftCallForm::SuperInit => (5, String::new(), String::new()),
                    SwiftCallForm::DynamicMember { raw_target } => {
                        (6, raw_target.budget_clone(bg)?, String::new())
                    }
                };
                SwCallSiteDto {
                    form_tag,
                    a,
                    b,
                    raw_target: c.raw_target.budget_clone(bg)?,
                    enclosing_symbol: c.enclosing_symbol.budget_clone(bg)?,
                    enclosing_type_key: c.enclosing_type_key.budget_clone(bg)?,
                    block_id: c.block_id as u64,
                    byte_offset: c.byte_offset as u64,
                    line: c.line,
                    args: bg.vec(c.args.iter(), |bg, ar| Ok({
                            let (kind_tag, ident) = match &ar.kind {
                                SwiftArgKind::IntLiteral => (0, String::new()),
                                SwiftArgKind::FloatLiteral => (1, String::new()),
                                SwiftArgKind::StringLiteral => (2, String::new()),
                                SwiftArgKind::BoolLiteral => (3, String::new()),
                                SwiftArgKind::NilLiteral => (4, String::new()),
                                SwiftArgKind::IdentExpr(id) => (5, id.budget_clone(bg)?),
                                SwiftArgKind::UnknownExpr => (6, String::new()),
                            };
                            SwCallArgDto {
                                label: ar.label.budget_clone(bg)?,
                                kind_tag,
                                ident,
                            }
                        }))?,
                    cfg_guarded: c.cfg_guarded,
                    has_trailing_closure: c.has_trailing_closure,
                    has_unsupported_args: c.has_unsupported_args,
                }
            }))?,
    })
}

fn res_to_dto_budgeted(
    bg: &mut CacheBudget<'_>,
    res: &FileResolutionOutput<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>>,
    nodes: Vec<SwIrNodeDto>,
    inv: &SwiftPhysicalInventory,
) -> CacheBudgetResult<SwResolvedDto> {
    Ok(SwResolvedDto {
        nodes,
        edges: bg.vec(res.edges.as_ref().iter(), |bg, e| Ok(SwIrEdgeDto {
                src: e.src.budget_clone(bg)?,
                dst: e.dst.budget_clone(bg)?,
                rel_tag: if e.fields().relation == RelationKind::Calls { 0 } else { 1 },
                prov_tag: match e.fields().kind {
                    EdgeProvenanceKind::LexicalDirectCall => 0,
                    EdgeProvenanceKind::ModuleQualifiedCall => 1,
                    EdgeProvenanceKind::SelfDirectMethodCall => 2,
                    EdgeProvenanceKind::SuperMethodDispatch => 3,
                    EdgeProvenanceKind::ExplicitClassBase => 4,
                    EdgeProvenanceKind::InterfaceExtends => 5,
                    EdgeProvenanceKind::ImplementsInterface => 6,
                    _ => 0,
                },
                site_file: e.site_file.budget_clone(bg)?,
                site_line: e.site_line,
                evidence: e.evidence.budget_clone(bg)?,
            }))?,
        unresolved: bg.vec(res.unresolved.as_ref().iter(), |bg, u| Ok({
                let kind_tag = match u.kind {
                    UnresolvedRefKind::Import => 0,
                    UnresolvedRefKind::Call => 1,
                    _ => 2,
                };
                let (reason_tag, detail, candidates) = match &u.reason {
                    UnresolvedRefReason::UnboundName => (0, String::new(), Vec::new()),
                    UnresolvedRefReason::ExternalOrMissingModule => {
                        (1, String::new(), Vec::new())
                    }
                    UnresolvedRefReason::DynamicCallee => (2, String::new(), Vec::new()),
                    UnresolvedRefReason::DynamicReceiver => (3, String::new(), Vec::new()),
                    UnresolvedRefReason::MacroOrCfgUnsupported => (4, String::new(), Vec::new()),
                    UnresolvedRefReason::UnsupportedBuildConfig { detail } => {
                        (5, detail.budget_clone(bg)?, Vec::new())
                    }
                    UnresolvedRefReason::AmbiguousTarget { candidates } => {
                        (6, String::new(), candidates.budget_clone(bg)?)
                    }
                    UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } => {
                        (7, String::new(), candidates.budget_clone(bg)?)
                    }
                    _ => (0, String::new(), Vec::new()),
                };
                SwUnresDto {
                    file: u.file.budget_clone(bg)?,
                    enclosing_symbol: u.enclosing_symbol.budget_clone(bg)?,
                    line: u.line,
                    kind_tag,
                    raw_target: u.raw_target.budget_clone(bg)?,
                    reason_tag,
                    detail,
                    candidates,
                }
            }))?,
        summary_module_name: res.summary.module_name.budget_clone(bg)?,
        summary_body_fp: res.summary.body_fp.budget_clone(bg)?,
        summary_completeness_tag: if res.summary.resolution_completeness
            == IrResolutionCompleteness::Complete
        {
            0
        } else {
            1
        },
        summary_has_wildcard: res.summary.has_wildcard_import,
        summary_parse_err_cnt: res.summary.parse_error_count,
        summary_parse_status: res.summary.capability.parse_status.budget_clone(bg)?,
        summary_sym_res: res.summary.capability.symbol_resolution.budget_clone(bg)?,
        summary_call_graph: res.summary.capability.call_graph.budget_clone(bg)?,
        file_resolution_fp: res.file_resolution_fp.budget_clone(bg)?,
        resolution_fp: res.resolution_fp.budget_clone(bg)?,
        rejected_swift_paths: bg.vec(inv.rejected_swift_paths.iter(), |bg, v| v.budget_clone(bg))?,
    })
}

/// Budgeted twin of `declaration_nodes`.
fn declaration_nodes_budgeted(bg: &mut CacheBudget<'_>, ext: &SwiftFileExtraction) -> CacheBudgetResult<Vec<SwIrNodeDto>> {
    bg.vec(ext.symbols.iter(), |bg, symbol| {
        let fingerprint = symbol.fingerprint.as_ref().map(|f| bg.fingerprint_storage(f)).transpose()?;
        let node = source_node_fields(ext, symbol, fingerprint.as_deref());
        Ok(SwIrNodeDto {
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
            is_ordinal: node.identity_stability == IrIdentityStability::SnapshotOrdinalOnly,
            has_parse_error: node.has_parse_error,
            resolution_fp: bg.string(node.resolution_fp)?,
            ast_v2_fp: fingerprint,
        })
    })
}

/// Governed resolved payload. Declaration nodes come from `ext` when the file
/// was just resolved, or are cloned from the decoded resolution otherwise.
fn encode_sw_resolved_admitted(
    res: &FileResolutionOutput<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>>,
    ext: Option<&SwiftFileExtraction>,
    inv: &SwiftPhysicalInventory,
    gov: &mut crate::resource::ResourceGovernor,
) -> CacheBudgetResult<(Vec<u8>, crate::resource::AdmissionGuard)> {
    let mut bg = CacheBudget::new(gov, "swift-cache-resolved-dto")?;
    let nodes = match ext {
        Some(ext) => declaration_nodes_budgeted(&mut bg, ext)?,
        None => res.nodes.budget_clone(&mut bg)?,
    };
    let dto = res_to_dto_budgeted(&mut bg, res, nodes, inv)?;
    let encoded = bg.encode(&dto, &sw_header());
    drop(dto);
    drop(bg);
    encoded
}

/// Governed Swift cache row: metadata, parsed payload, declaration nodes and
/// resolved payload are each admitted before allocation.
fn encode_cache_row_admitted(
    rel: &str, ext: &SwiftFileExtraction,
    res: &FileResolutionOutput<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>>,
    inventory: &SwiftPhysicalInventory,
    gov: &mut crate::resource::ResourceGovernor,
) -> CacheBudgetResult<crate::ir_cache::AdmittedCacheRow> {
    let mut meta = CacheBudget::new(gov, "swift-cache-row-meta")?;
    let rel_path = meta.string(rel)?;
    let content_blake3 = meta.string(&ext.body_fp)?;
    let body_fp = meta.string(&ext.body_fp)?;
    let file_resolution_fp = meta.string(&res.file_resolution_fp)?;
    let resolution_fp = meta.string(&res.resolution_fp)?;
    let parse_status = meta.string(ext.parse_status.as_str())?;
    let forward_file_deps = meta.tree_set(res.file_deps.iter().map(String::as_str))?;
    let unresolved_waiter_keys = meta.tree_set(res.waiter_keys.iter().map(String::as_str))?;
    let meta_guard = meta.into_guard();
    let mut bg = CacheBudget::new(gov, "swift-cache-parsed-dto")?;
    let parsed_dto = ext_to_dto_budgeted(&mut bg, ext)?;
    let parsed = bg.encode(&parsed_dto, &sw_header());
    drop(parsed_dto);
    drop(bg);
    let (parsed_payload, parsed_guard) = parsed?;
    let (resolved_payload, resolved_guard) = encode_sw_resolved_admitted(res, Some(ext), inventory, gov)?;
    crate::ir_cache::AdmittedCacheRow::new(
        ExportedPartitionFile {
            partition: "swift",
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
    rel: &str, ext: &SwiftFileExtraction, res: &FileResolutionOutput<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>>, inventory: &SwiftPhysicalInventory,
) -> Result<ExportedPartitionFile, IrCacheError> {
    let parsed_payload = encode_sw_parsed_v1(ext)?;
    let resolved_payload = encode_sw_resolved_v1(res, inventory)?;
    Ok(ExportedPartitionFile {
        partition: "swift",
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
        forward_file_deps: res.file_deps.clone(),
        dep_group: None,
        unresolved_waiter_keys: res.waiter_keys.clone(),
    })
}

#[cfg(any(test, feature = "compact-test-support"))]
fn encode_sw_parsed_v1(ext: &SwiftFileExtraction) -> Result<Vec<u8>, IrCacheError> {
    let dto = ext_to_dto(ext);
    let raw = rkyv::to_bytes::<rancor::Error>(&dto)
        .map_err(|e| IrCacheError::Codec(format!("SWIRV parsed serialize failed: {e}")))?;
    Ok(frame_sw_blob(&raw))
}
#[cfg(any(test, feature = "compact-test-support"))]

fn decode_sw_parsed_v1(
    bytes: &[u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
) -> Result<SwiftFileExtraction, IrCacheError> {
    if bytes.len() > max_blob_bytes {
        return Err(IrCacheError::CapExceeded("SWIRV parsed blob exceeds max_blob_bytes".to_string()));
    }
    *decoded_acc = decoded_acc.saturating_add(bytes.len());
    if *decoded_acc > max_total_bytes {
        return Err(IrCacheError::CapExceeded("SWIRV total bytes exceed max_total_bytes".to_string()));
    }
    let (fmt, sem, epoch, adm) = inspect_sw_header(bytes)?;
    if fmt != SW_IR_CACHE_FORMAT_VER
        || sem != SWIFT_SEMANTICS_COMPAT_VER
        || epoch != SWIFT_GRAMMAR_EPOCH
        || adm != SW_ADMISSION_POLICY_VER
    {
        return Err(IrCacheError::IncompatiblePartition(format!(
            "SWIRV parsed header mismatch ({fmt},{sem},{epoch},{adm})"
        )));
    }
    let body = &bytes[SW_HEADER_LEN..];
    let mut aligned = rkyv::util::AlignedVec::<16>::with_capacity(body.len());
    aligned.extend_from_slice(body);
    let dto = rkyv::from_bytes::<SwParsedDto, rancor::Error>(&aligned)
        .map_err(|e| IrCacheError::Codec(format!("SWIRV parsed decode failed: {e}")))?;
    dto_to_ext(dto)
}

#[cfg(any(test, feature = "compact-test-support"))]
fn encode_sw_resolved_v1(
    res: &FileResolutionOutput<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>>,
    inv: &SwiftPhysicalInventory,
) -> Result<Vec<u8>, IrCacheError> {
    let dto = res_to_dto(res, inv);
    let raw = rkyv::to_bytes::<rancor::Error>(&dto)
        .map_err(|e| IrCacheError::Codec(format!("SWIRV resolved serialize failed: {e}")))?;
    Ok(frame_sw_blob(&raw))
}

crate::ir_cache::decode_heap_struct! {
    SwResolvedDto => ArchivedSwResolvedDto {
        nodes, edges, unresolved, summary_module_name, summary_body_fp, summary_completeness_tag,
        summary_has_wildcard, summary_parse_err_cnt, summary_parse_status, summary_sym_res, summary_call_graph,
        file_resolution_fp, resolution_fp, rejected_swift_paths,
    };
    SwIrNodeDto => ArchivedSwIrNodeDto {
        canonical_key, file_path, module_name, container, name, qualified_name, kind, start_line, end_line,
        is_module, is_ordinal, has_parse_error, ast_v2_fp, resolution_fp,
    };
    SwIrEdgeDto => ArchivedSwIrEdgeDto { src, dst, rel_tag, prov_tag, site_file, site_line, evidence };
    SwUnresDto => ArchivedSwUnresDto {
        file, enclosing_symbol, line, kind_tag, raw_target, reason_tag, detail, candidates,
    };
}

/// Owned bytes `dto_to_res` allocates beyond the consumed DTO: the converted
/// edge and unresolved vectors, the unresolved stable sort, the summary
/// path/fingerprint copies and language label, and the inventory set.
fn sw_resolved_conversion_bytes(
    archived: &ArchivedSwResolvedDto, acc: &mut crate::ir_cache::DecodeBytes,
) -> Result<(), crate::resource::ResourceBudgetError> {
    acc.rows::<PartitionEdge>(archived.edges.len())?;
    acc.rows::<UnresolvedReference>(archived.unresolved.len())?;
    acc.sort_scratch::<UnresolvedReference>(archived.unresolved.len())?;
    if let Some(node) = archived.nodes.first() {
        acc.text(&node.file_path)?;
    }
    acc.text(&archived.summary_body_fp)?;
    acc.text(&archived.resolution_fp)?;
    acc.add("swift".len())?;
    acc.collect_tree::<String, ()>(archived.rejected_swift_paths.len())
}

/// Heap held by a decoded Swift inventory; `sw_resolved_conversion_bytes`
/// and the deserialized path text admit at least this.
fn sw_inventory_heap(inv: &SwiftPhysicalInventory) -> Result<usize, crate::resource::ResourceBudgetError> {
    let mut bytes = crate::ir_cache::DecodeBytes::default();
    bytes.tree::<String, ()>(inv.rejected_swift_paths.len())?;
    inv.rejected_swift_paths.iter().try_for_each(|path| bytes.add(path.capacity()))?;
    Ok(bytes.bytes())
}

/// Decodes a stored Swift resolved payload under a reservation computed
/// from the validated archive before any owned state is materialized. The
/// returned guard covers the decoded state and must outlive it.
fn decode_sw_resolved_admitted(
    bytes: &[u8],
    limits: priornoesis_storage::IrCacheLimits,
    decoded_acc: &mut usize,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<((FileResolutionOutput, SwiftPhysicalInventory), crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    if bytes.len() > limits.max_blob_bytes {
        return Err(IrCacheError::CapExceeded("SWIRV resolved blob exceeds max_blob_bytes".to_string()).into());
    }
    *decoded_acc = decoded_acc.saturating_add(bytes.len());
    if *decoded_acc > limits.max_total_hydrated_bytes {
        return Err(IrCacheError::CapExceeded("SWIRV total bytes exceed max_total_bytes".to_string()).into());
    }
    let (fmt, sem, epoch, adm) = inspect_sw_header(bytes)?;
    if fmt != SW_IR_CACHE_FORMAT_VER
        || sem != SWIFT_SEMANTICS_COMPAT_VER
        || epoch != SWIFT_GRAMMAR_EPOCH
        || adm != SW_ADMISSION_POLICY_VER
    {
        return Err(IrCacheError::IncompatiblePartition(format!(
            "SWIRV resolved header mismatch ({fmt},{sem},{epoch},{adm})"
        )).into());
    }
    crate::ir_cache::decode_archive_admitted::<SwResolvedDto, _, _>(
        &bytes[SW_HEADER_LEN..], gov, "swift-cache-resolution", sw_resolved_conversion_bytes, dto_to_res,
    )
}
#[cfg(any(test, feature = "compact-test-support"))]

fn decode_sw_resolved_v1(
    bytes: &[u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
) -> Result<(FileResolutionOutput, SwiftPhysicalInventory), IrCacheError> {
    if bytes.len() > max_blob_bytes {
        return Err(IrCacheError::CapExceeded(
            "SWIRV resolved blob exceeds max_blob_bytes".to_string(),
        ));
    }
    *decoded_acc = decoded_acc.saturating_add(bytes.len());
    if *decoded_acc > max_total_bytes {
        return Err(IrCacheError::CapExceeded(
            "SWIRV total bytes exceed max_total_bytes".to_string(),
        ));
    }
    let (fmt, sem, epoch, adm) = inspect_sw_header(bytes)?;
    if fmt != SW_IR_CACHE_FORMAT_VER
        || sem != SWIFT_SEMANTICS_COMPAT_VER
        || epoch != SWIFT_GRAMMAR_EPOCH
        || adm != SW_ADMISSION_POLICY_VER
    {
        return Err(IrCacheError::IncompatiblePartition(format!(
            "SWIRV resolved header mismatch ({fmt},{sem},{epoch},{adm})"
        )));
    }
    let body = &bytes[SW_HEADER_LEN..];
    let mut aligned = rkyv::util::AlignedVec::<16>::with_capacity(body.len());
    aligned.extend_from_slice(body);
    let dto = rkyv::from_bytes::<SwResolvedDto, rancor::Error>(&aligned)
        .map_err(|e| IrCacheError::Codec(format!("SWIRV resolved decode failed: {e}")))?;
    dto_to_res(dto)
}

#[cfg(any(test, feature = "compact-test-support"))]
fn ext_to_dto(ext: &SwiftFileExtraction) -> SwParsedDto {
    SwParsedDto {
        rel_path: ext.rel_path.clone(),
        module_name: ext.module_name.clone(),
        is_admitted: ext.is_admitted,
        body_fp: ext.body_fp.clone(),
        ast_v2_fp: ext.ast_v2_fp.clone(),
        parse_status_tag: match ext.parse_status {
            SwiftParseStatus::Ok => 0,
            SwiftParseStatus::PartialError => 1,
            SwiftParseStatus::Failed => 2,
        },
        parse_error_count: ext.parse_error_count,
        has_wildcard_import: ext.has_wildcard_import,
        file_has_unclosed_cfg: ext.file_has_unclosed_cfg,
        imports: ext
            .imports
            .iter()
            .map(|i| SwImportDto {
                raw_module: i.raw_module.clone(),
                line: i.line,
            })
            .collect(),
        local_extension_targets: ext.local_extension_targets.iter().cloned().collect(),
        typealias_names: ext.typealias_names.iter().cloned().collect(),
        nested_type_names: ext.nested_type_names.iter().cloned().collect(),
        inheritance_entries: ext
            .inheritance_entries
            .iter()
            .map(|e| SwInheritDto {
                owner_key: e.owner_key.clone(),
                owner_kind: e.owner_kind.clone(),
                raw_target: e.raw_target.clone(),
                line: e.line,
                cfg_guarded: e.cfg_guarded,
            })
            .collect(),
        symbols: ext
            .symbols
            .iter()
            .map(|s| SwSymbolDto {
                key: s.key.clone(),
                container: s.container.clone(),
                name: s.name.clone(),
                qualified_name: s.qualified_name.clone(),
                kind: s.kind.clone(),
                start_line: s.start_line,
                end_line: s.end_line,
                header_start_byte: s.header_start_byte as u64,
                decl_end_byte: s.decl_end_byte as u64,
                stmt_end_byte: s.stmt_end_byte as u64,
                name_start_byte: s.name_start_byte as u64,
                name_end_byte: s.name_end_byte as u64,
                body_start_byte: s.body_start_byte as u64,
                body_end_byte: s.body_end_byte as u64,
                visibility_tag: match s.visibility {
                    SwiftVisibility::DefaultInternal => 0,
                    SwiftVisibility::Private => 1,
                    SwiftVisibility::Fileprivate => 2,
                    SwiftVisibility::Public => 3,
                    SwiftVisibility::Open => 4,
                },
                effective_file_local: s.effective_file_local,
                is_final_type: s.is_final_type,
                is_generic: s.is_generic,
                generic_param_names: s.generic_param_names.clone(),
                enclosing_is_generic: s.enclosing_is_generic,
                has_unparsed_or_pack_params: s.has_unparsed_or_pack_params,
                dispatch_tag: match s.dispatch {
                    None => 0,
                    Some(SwiftCallableDispatch::NormalMethod) => 1,
                    Some(SwiftCallableDispatch::FinalMethod) => 2,
                    Some(SwiftCallableDispatch::StaticMethod) => 3,
                    Some(SwiftCallableDispatch::ClassMethod) => 4,
                    Some(SwiftCallableDispatch::FinalClassMethod) => 5,
                    Some(SwiftCallableDispatch::FreeFunction) => 6,
                    Some(SwiftCallableDispatch::Constructor) => 7,
                },
                params: s
                    .params
                    .iter()
                    .map(|p| SwParamDto {
                        external_label: p.external_label.clone(),
                        internal_name: p.internal_name.clone(),
                        norm_type: p.norm_type.clone(),
                        is_variadic: p.is_variadic,
                        has_default: p.has_default,
                        has_unsupported_modifier: p.has_unsupported_modifier,
                    })
                    .collect(),
                full_sig: s.full_sig.clone(),
                sig_hash: s.sig_hash.clone(),
                is_ordinal: s.identity_stability == IrIdentityStability::SnapshotOrdinalOnly,
                has_parse_error: s.has_parse_error,
                cfg_guarded: s.cfg_guarded,
                enclosing_block_id: s.enclosing_block_id as u64,
                owner_type_key: s.owner_type_key.clone(),
                fingerprint: s.fingerprint.as_ref().map(Fingerprint::as_storage_string),
            })
            .collect(),
        blocks: ext
            .blocks
            .iter()
            .map(|b| SwBlockDto {
                id: b.id as u64,
                parent_id: b.parent_id.map(|v| v as u64),
                owner_callable_key: b.owner_callable_key.clone(),
                owner_type_key: b.owner_type_key.clone(),
                start_byte: b.start_byte as u64,
                end_byte: b.end_byte as u64,
                in_callable_scope: b.in_callable_scope,
                unmodeled_binding_after_byte: b.unmodeled_binding_after_byte.map(|v| v as u64),
            })
            .collect(),
        local_bindings: ext
            .local_bindings
            .iter()
            .map(|lb| SwLocalBindingDto {
                block_id: lb.block_id as u64,
                name: lb.name.clone(),
                decl_start_byte: lb.decl_start_byte as u64,
            })
            .collect(),
        call_sites: ext
            .call_sites
            .iter()
            .map(|c| {
                let (form_tag, a, b) = match &c.form {
                    SwiftCallForm::DirectUnqualified { callee_name } => {
                        (0, callee_name.clone(), String::new())
                    }
                    SwiftCallForm::TypeOrModuleQualified {
                        qualifier,
                        member_name,
                    } => (1, qualifier.clone(), member_name.clone()),
                    SwiftCallForm::SelfMethod { member_name } => {
                        (2, member_name.clone(), String::new())
                    }
                    SwiftCallForm::SuperMethod { member_name } => {
                        (3, member_name.clone(), String::new())
                    }
                    SwiftCallForm::SelfInit => (4, String::new(), String::new()),
                    SwiftCallForm::SuperInit => (5, String::new(), String::new()),
                    SwiftCallForm::DynamicMember { raw_target } => {
                        (6, raw_target.clone(), String::new())
                    }
                };
                SwCallSiteDto {
                    form_tag,
                    a,
                    b,
                    raw_target: c.raw_target.clone(),
                    enclosing_symbol: c.enclosing_symbol.clone(),
                    enclosing_type_key: c.enclosing_type_key.clone(),
                    block_id: c.block_id as u64,
                    byte_offset: c.byte_offset as u64,
                    line: c.line,
                    args: c
                        .args
                        .iter()
                        .map(|ar| {
                            let (kind_tag, ident) = match &ar.kind {
                                SwiftArgKind::IntLiteral => (0, String::new()),
                                SwiftArgKind::FloatLiteral => (1, String::new()),
                                SwiftArgKind::StringLiteral => (2, String::new()),
                                SwiftArgKind::BoolLiteral => (3, String::new()),
                                SwiftArgKind::NilLiteral => (4, String::new()),
                                SwiftArgKind::IdentExpr(id) => (5, id.clone()),
                                SwiftArgKind::UnknownExpr => (6, String::new()),
                            };
                            SwCallArgDto {
                                label: ar.label.clone(),
                                kind_tag,
                                ident,
                            }
                        })
                        .collect(),
                    cfg_guarded: c.cfg_guarded,
                    has_trailing_closure: c.has_trailing_closure,
                    has_unsupported_args: c.has_unsupported_args,
                }
            })
            .collect(),
    }
}

fn parse_ast_v2_fingerprint(fp: &str) -> Option<Fingerprint> {
    let m = Fingerprint::parse_ast_v2(fp)?;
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
}

fn dto_to_ext(d: SwParsedDto) -> Result<SwiftFileExtraction, IrCacheError> {
    let mut symbols = Vec::with_capacity(d.symbols.len());
    for s in d.symbols {
        let Some(sk) = SymbolKey::from_canonical_string(&s.key) else {
            return Err(IrCacheError::Codec(format!("invalid cached Swift SymbolKey '{}'", s.key)));
        };
        let fp = s.fingerprint.as_deref().and_then(parse_ast_v2_fingerprint);
        symbols.push(SwiftSymbol {
            key: s.key,
            symbol_key: sk,
            container: s.container,
            name: s.name,
            qualified_name: s.qualified_name,
            kind: s.kind,
            start_line: s.start_line,
            end_line: s.end_line,
            header_start_byte: s.header_start_byte as usize,
            decl_end_byte: s.decl_end_byte as usize,
            stmt_end_byte: s.stmt_end_byte as usize,
            name_start_byte: s.name_start_byte as usize,
            name_end_byte: s.name_end_byte as usize,
            body_start_byte: s.body_start_byte as usize,
            body_end_byte: s.body_end_byte as usize,
            visibility: match s.visibility_tag {
                1 => SwiftVisibility::Private,
                2 => SwiftVisibility::Fileprivate,
                3 => SwiftVisibility::Public,
                4 => SwiftVisibility::Open,
                _ => SwiftVisibility::DefaultInternal,
            },
            effective_file_local: s.effective_file_local,
            is_final_type: s.is_final_type,
            is_generic: s.is_generic,
            generic_param_names: s.generic_param_names,
            enclosing_is_generic: s.enclosing_is_generic,
            has_unparsed_or_pack_params: s.has_unparsed_or_pack_params,
            dispatch: match s.dispatch_tag {
                1 => Some(SwiftCallableDispatch::NormalMethod),
                2 => Some(SwiftCallableDispatch::FinalMethod),
                3 => Some(SwiftCallableDispatch::StaticMethod),
                4 => Some(SwiftCallableDispatch::ClassMethod),
                5 => Some(SwiftCallableDispatch::FinalClassMethod),
                6 => Some(SwiftCallableDispatch::FreeFunction),
                7 => Some(SwiftCallableDispatch::Constructor),
                _ => None,
            },
            params: s
                .params
                .into_iter()
                .map(|p| SwiftParamSpec {
                    external_label: p.external_label,
                    internal_name: p.internal_name,
                    norm_type: p.norm_type,
                    is_variadic: p.is_variadic,
                    has_default: p.has_default,
                    has_unsupported_modifier: p.has_unsupported_modifier,
                })
                .collect(),
            full_sig: s.full_sig,
            sig_hash: s.sig_hash,
            identity_stability: if s.is_ordinal {
                IrIdentityStability::SnapshotOrdinalOnly
            } else {
                IrIdentityStability::DurableCanonical
            },
            has_parse_error: s.has_parse_error,
            cfg_guarded: s.cfg_guarded,
            enclosing_block_id: s.enclosing_block_id as usize,
            owner_type_key: s.owner_type_key,
            fingerprint: fp,
        });
    }

    Ok(SwiftFileExtraction {
        rel_path: d.rel_path,
        module_name: d.module_name,
        is_admitted: d.is_admitted,
        body_fp: d.body_fp,
        ast_v2_fp: d.ast_v2_fp,
        parse_status: match d.parse_status_tag {
            0 => SwiftParseStatus::Ok,
            1 => SwiftParseStatus::PartialError,
            _ => SwiftParseStatus::Failed,
        },
        parse_error_count: d.parse_error_count,
        has_wildcard_import: d.has_wildcard_import,
        file_has_unclosed_cfg: d.file_has_unclosed_cfg,
        imports: d
            .imports
            .into_iter()
            .map(|i| SwiftImport {
                raw_module: i.raw_module,
                line: i.line,
            })
            .collect(),
        local_extension_targets: d.local_extension_targets.into_iter().collect(),
        typealias_names: d.typealias_names.into_iter().collect(),
        nested_type_names: d.nested_type_names.into_iter().collect(),
        inheritance_entries: d
            .inheritance_entries
            .into_iter()
            .map(|e| SwiftInheritanceEntry {
                owner_key: e.owner_key,
                owner_kind: e.owner_kind,
                raw_target: e.raw_target,
                line: e.line,
                cfg_guarded: e.cfg_guarded,
            })
            .collect(),
        symbols,
        blocks: d
            .blocks
            .into_iter()
            .map(|b| SwiftLexicalBlock {
                id: b.id as usize,
                parent_id: b.parent_id.map(|v| v as usize),
                owner_callable_key: b.owner_callable_key,
                owner_type_key: b.owner_type_key,
                start_byte: b.start_byte as usize,
                end_byte: b.end_byte as usize,
                in_callable_scope: b.in_callable_scope,
                unmodeled_binding_after_byte: b.unmodeled_binding_after_byte.map(|v| v as usize),
            })
            .collect(),
        local_bindings: d
            .local_bindings
            .into_iter()
            .map(|lb| SwiftLocalBinding {
                block_id: lb.block_id as usize,
                name: lb.name,
                decl_start_byte: lb.decl_start_byte as usize,
            })
            .collect(),
        call_sites: d
            .call_sites
            .into_iter()
            .map(|c| {
                let form = match c.form_tag {
                    0 => SwiftCallForm::DirectUnqualified { callee_name: c.a },
                    1 => SwiftCallForm::TypeOrModuleQualified {
                        qualifier: c.a,
                        member_name: c.b,
                    },
                    2 => SwiftCallForm::SelfMethod { member_name: c.a },
                    3 => SwiftCallForm::SuperMethod { member_name: c.a },
                    4 => SwiftCallForm::SelfInit,
                    5 => SwiftCallForm::SuperInit,
                    _ => SwiftCallForm::DynamicMember { raw_target: c.a },
                };
                SwiftCallSite {
                    form,
                    raw_target: c.raw_target,
                    enclosing_symbol: c.enclosing_symbol,
                    enclosing_type_key: c.enclosing_type_key,
                    block_id: c.block_id as usize,
                    byte_offset: c.byte_offset as usize,
                    line: c.line,
                    args: c
                        .args
                        .into_iter()
                        .map(|ar| SwiftCallArg {
                            label: ar.label,
                            kind: match ar.kind_tag {
                                0 => SwiftArgKind::IntLiteral,
                                1 => SwiftArgKind::FloatLiteral,
                                2 => SwiftArgKind::StringLiteral,
                                3 => SwiftArgKind::BoolLiteral,
                                4 => SwiftArgKind::NilLiteral,
                                5 => SwiftArgKind::IdentExpr(ar.ident),
                                _ => SwiftArgKind::UnknownExpr,
                            },
                        })
                        .collect(),
                    cfg_guarded: c.cfg_guarded,
                    has_trailing_closure: c.has_trailing_closure,
                    has_unsupported_args: c.has_unsupported_args,
                }
            })
            .collect(),
    })
}

#[cfg(any(test, feature = "compact-test-support"))]
fn res_to_dto(res: &FileResolutionOutput<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>>, inv: &SwiftPhysicalInventory) -> SwResolvedDto {
    SwResolvedDto {
        nodes: res.nodes.clone(),
        edges: res
            .edges
            .as_ref()
            .iter()
            .map(|e| SwIrEdgeDto {
                src: e.src.clone(),
                dst: e.dst.clone(),
                rel_tag: if e.fields().relation == RelationKind::Calls { 0 } else { 1 },
                prov_tag: match e.fields().kind {
                    EdgeProvenanceKind::LexicalDirectCall => 0,
                    EdgeProvenanceKind::ModuleQualifiedCall => 1,
                    EdgeProvenanceKind::SelfDirectMethodCall => 2,
                    EdgeProvenanceKind::SuperMethodDispatch => 3,
                    EdgeProvenanceKind::ExplicitClassBase => 4,
                    EdgeProvenanceKind::InterfaceExtends => 5,
                    EdgeProvenanceKind::ImplementsInterface => 6,
                    _ => 0,
                },
                site_file: e.site_file.clone(),
                site_line: e.site_line,
                evidence: e.evidence.clone(),
            })
            .collect(),
        unresolved: res
            .unresolved
            .as_ref()
            .iter()
            .map(|u| {
                let kind_tag = match u.kind {
                    UnresolvedRefKind::Import => 0,
                    UnresolvedRefKind::Call => 1,
                    _ => 2,
                };
                let (reason_tag, detail, candidates) = match &u.reason {
                    UnresolvedRefReason::UnboundName => (0, String::new(), Vec::new()),
                    UnresolvedRefReason::ExternalOrMissingModule => {
                        (1, String::new(), Vec::new())
                    }
                    UnresolvedRefReason::DynamicCallee => (2, String::new(), Vec::new()),
                    UnresolvedRefReason::DynamicReceiver => (3, String::new(), Vec::new()),
                    UnresolvedRefReason::MacroOrCfgUnsupported => (4, String::new(), Vec::new()),
                    UnresolvedRefReason::UnsupportedBuildConfig { detail } => {
                        (5, detail.clone(), Vec::new())
                    }
                    UnresolvedRefReason::AmbiguousTarget { candidates } => {
                        (6, String::new(), candidates.clone())
                    }
                    UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } => {
                        (7, String::new(), candidates.clone())
                    }
                    _ => (0, String::new(), Vec::new()),
                };
                SwUnresDto {
                    file: u.file.clone(),
                    enclosing_symbol: u.enclosing_symbol.clone(),
                    line: u.line,
                    kind_tag,
                    raw_target: u.raw_target.clone(),
                    reason_tag,
                    detail,
                    candidates,
                }
            })
            .collect(),
        summary_module_name: res.summary.module_name.clone(),
        summary_body_fp: res.summary.body_fp.clone(),
        summary_completeness_tag: if res.summary.resolution_completeness
            == IrResolutionCompleteness::Complete
        {
            0
        } else {
            1
        },
        summary_has_wildcard: res.summary.has_wildcard_import,
        summary_parse_err_cnt: res.summary.parse_error_count,
        summary_parse_status: res.summary.capability.parse_status.clone(),
        summary_sym_res: res.summary.capability.symbol_resolution.clone(),
        summary_call_graph: res.summary.capability.call_graph.clone(),
        file_resolution_fp: res.file_resolution_fp.clone(),
        resolution_fp: res.resolution_fp.clone(),
        rejected_swift_paths: inv.rejected_swift_paths.iter().cloned().collect(),
    }
}

fn dto_to_res(d: SwResolvedDto) -> Result<(FileResolutionOutput, SwiftPhysicalInventory), IrCacheError> {
    let nodes = d.nodes;

    let edges: Vec<PartitionEdge> = d
        .edges
        .into_iter()
        .map(|e| {
            let rel = if e.rel_tag == 0 {
                RelationKind::Calls
            } else {
                RelationKind::Inherits
            };
            let prov = match e.prov_tag {
                0 => EdgeProvenanceKind::LexicalDirectCall,
                1 => EdgeProvenanceKind::ModuleQualifiedCall,
                2 => EdgeProvenanceKind::SelfDirectMethodCall,
                3 => EdgeProvenanceKind::SuperMethodDispatch,
                4 => EdgeProvenanceKind::ExplicitClassBase,
                5 => EdgeProvenanceKind::InterfaceExtends,
                _ => EdgeProvenanceKind::ImplementsInterface,
            };
            PartitionEdge::new(e.src, e.dst, rel, prov, e.site_file, e.site_line, e.evidence)
        })
        .collect();

    let mut unresolved: Vec<UnresolvedReference> = d
        .unresolved
        .into_iter()
        .map(|u| {
            let kind = match u.kind_tag {
                0 => UnresolvedRefKind::Import,
                1 => UnresolvedRefKind::Call,
                _ => UnresolvedRefKind::Inheritance,
            };
            let reason = match u.reason_tag {
                1 => UnresolvedRefReason::ExternalOrMissingModule,
                2 => UnresolvedRefReason::DynamicCallee,
                3 => UnresolvedRefReason::DynamicReceiver,
                4 => UnresolvedRefReason::MacroOrCfgUnsupported,
                5 => UnresolvedRefReason::UnsupportedBuildConfig { detail: u.detail },
                6 => UnresolvedRefReason::AmbiguousTarget {
                    candidates: u.candidates,
                },
                7 => UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                    candidates: u.candidates,
                },
                _ => UnresolvedRefReason::UnboundName,
            };
            UnresolvedReference {
                file: u.file,
                enclosing_symbol: u.enclosing_symbol,
                line: u.line,
                kind,
                raw_target: u.raw_target,
                reason,
            }
        })
        .collect();
    unresolved.sort();
    unresolved.dedup();

    let rel_path = nodes
        .first()
        .map(|n| n.file_path.clone())
        .unwrap_or_default();

    let summary = FileIrSummary {
        rel_path,
        module_name: d.summary_module_name,
        content_blake3: d.summary_body_fp.clone(),
        body_fp: d.summary_body_fp,
        resolution_fp: d.resolution_fp.clone(),
        resolution_completeness: if d.summary_completeness_tag == 0 {
            IrResolutionCompleteness::Complete
        } else {
            IrResolutionCompleteness::ConservativeApproximate
        },
        has_wildcard_import: d.summary_has_wildcard,
        parse_error_count: d.summary_parse_err_cnt,
        capability: FileCapability {
            language: "swift".to_string(),
            analysis_tier: 1,
            parse_status: d.summary_parse_status,
            symbol_resolution: d.summary_sym_res,
            call_graph: d.summary_call_graph,
            unresolved_references: unresolved.len() as u32,
        },
    };

    let inv = SwiftPhysicalInventory {
        rejected_swift_paths: d.rejected_swift_paths.into_iter().collect(),
    };

    Ok((
        FileResolutionOutput {
            nodes,
            edges,
            unresolved,
            file_deps: BTreeSet::new(),
            waiter_keys: BTreeSet::new(),
            summary,
            file_resolution_fp: d.file_resolution_fp,
            resolution_fp: d.resolution_fp,
        },
        inv,
    ))
}

#[cfg(test)]
mod d2_codec_tests {
    use super::*;

    #[cfg(feature = "compact-test-support")]
    #[test]
    fn s4_hydration_swift_decode_admission_covers_resolved_heavy_rows() {
        use crate::ir_cache::decode_admission_controls::{covered_and_denied, rows};
        let limits = priornoesis_storage::IrCacheLimits::default();
        for (calls, decls) in [(0usize, 0usize), (25, 0), (40, 30), (3_500, 0), (7_000, 0), (0, 2_000), (3_500, 2_000)] {
            let body: String = (0..calls).map(|i| format!("    missingTarget{i:05}(arg{})\n", i % 7)).collect();
            let defs: String = (0..decls).map(|i| format!("public func declared{i:05}(a: Int, b: String?) -> Int {{ return a }}\n")).collect();
            let mut srcs = BTreeMap::new();
            srcs.insert("Sources/App/Heavy.swift".to_string(), format!("{defs}public func heavyEntry() {{\n{body}}}\n").into_bytes());
            srcs.insert("Sources/App/Tiny.swift".to_string(), b"public func tinyValue() -> Int { return 1 }\n".to_vec());
            let rows = rows(SwiftGraphBuilder::build_from_sources(&srcs).export_cache_entries().unwrap());
            for row in &rows {
                let label = format!("swift calls={calls} decls={decls} {}", row.rel_path);
                covered_and_denied(&format!("{label} resolved"), |gov| {
                    decode_sw_resolved_admitted(&row.resolved_payload, limits, &mut 0, gov)
                });
                covered_and_denied(&format!("{label} resolved retaining inventory"), |gov| {
                    let ((res, inventory), mut guard) = decode_sw_resolved_admitted(&row.resolved_payload, limits, &mut 0, gov)?;
                    let retained = sw_inventory_heap(&inventory).map_err(crate::ir_cache::CompactCacheLoadError::Resource)?;
                    let inventory_guard = guard.split_off(retained as u64);
                    drop((res, guard));
                    Ok((inventory, inventory_guard))
                });
            }
        }
    }

    #[test]
    fn p2d_def010_swift_unaligned_valid_slice_and_cap_exceeded() {
        let mut srcs = BTreeMap::new();
        srcs.insert(
            "Sources/App/Prov.swift".to_string(),
            b"public func helper() -> Int { return 1 }\n".to_vec(),
        );
        srcs.insert(
            "Sources/App/Use.swift".to_string(),
            b"public func main() -> Int { return helper() }\n".to_vec(),
        );
        let sb = SwiftGraphBuilder::build_from_sources(&srcs);
        let entries = sb.export_cache_entries().unwrap();
        let entry = &entries[0];

        let mut p_backing =
            rkyv::util::AlignedVec::<16>::with_capacity(entry.parsed_payload.len() + 1);
        p_backing.push(0xAA);
        p_backing.extend_from_slice(&entry.parsed_payload);
        let p_unaligned = &p_backing[1..];
        assert_ne!(p_unaligned.as_ptr() as usize % 16, 0);
        let mut acc = 0usize;
        let p_dec = decode_sw_parsed_v1(p_unaligned, usize::MAX, usize::MAX, &mut acc).unwrap();
        assert_eq!(p_dec.rel_path, entry.rel_path);

        let mut r_backing =
            rkyv::util::AlignedVec::<16>::with_capacity(entry.resolved_payload.len() + 1);
        r_backing.push(0xBB);
        r_backing.extend_from_slice(&entry.resolved_payload);
        let r_unaligned = &r_backing[1..];
        assert_ne!(r_unaligned.as_ptr() as usize % 16, 0);
        let mut racc = 0usize;
        let (r_dec, _) =
            decode_sw_resolved_v1(r_unaligned, usize::MAX, usize::MAX, &mut racc).unwrap();
        assert_eq!(r_dec.summary.rel_path, entry.rel_path);

        let mut cap_acc = 0usize;
        assert!(matches!(
            decode_sw_parsed_v1(
                &entry.parsed_payload,
                entry.parsed_payload.len() - 1,
                usize::MAX,
                &mut cap_acc,
            ),
            Err(IrCacheError::CapExceeded(_))
        ));
        let mut cap_acc2 = 0usize;
        assert!(matches!(
            decode_sw_resolved_v1(
                &entry.resolved_payload,
                usize::MAX,
                entry.resolved_payload.len() - 1,
                &mut cap_acc2,
            ),
            Err(IrCacheError::CapExceeded(_))
        ));
    }
}

fn admit_swift_resolution(
    ext: &SwiftFileExtraction, source_len: usize, gov: &mut crate::resource::ResourceGovernor,
) -> Result<crate::resource::AdmissionGuard, crate::resource::ResourceBudgetError> {
    use crate::partition_driver::{add_work, admit_working_set, RESOLVER_ROW_WIDTH};
    const RESOURCE: &str = "swift-resolver-collections";
    let local_rows = add_work(ext.symbols.len(), ext.blocks.len(), RESOURCE)?;
    let local_rows = add_work(local_rows, ext.local_bindings.len(), RESOURCE)?;
    let key_bytes = ext.symbols.iter().try_fold(0, |total, symbol| {
        add_work(total, symbol.key.len() + std::mem::size_of::<String>(), RESOURCE)
    })?;
    // FileScope borrows the file's declarations. One lookup can
    // temporarily copy its ambiguity keys, even if candidates
    // come from more than one local bucket. Completed results
    // are charged from their own rows and strings.
    admit_working_set(gov, RESOURCE, &[
        (local_rows, RESOLVER_ROW_WIDTH), (ext.imports.len(), RESOLVER_ROW_WIDTH),
        (4, key_bytes), (4, source_len),
    ])
}

mod compact_driver {
    use super::*;
    use crate::compact_ir::CompactGraphSink;
    use crate::ir_cache::CacheRowVisitor;
    use crate::partition_driver::{
        compact_error, DependencySink, LanguagePartitionDriver,
        SourceBatch, SourceBatches,
    };
    use crate::publish::PublishError;
    use crate::resource::ResourceGovernor;
    use crate::workspace_ir::PartitionKind;

    #[derive(Default)]
    pub(crate) struct SwiftPartitionDriver(crate::swift_lang::SwiftParser);

    impl LanguagePartitionDriver for SwiftPartitionDriver {
        fn kind(&self) -> PartitionKind {
            PartitionKind::Swift
        }

        fn extract_batch(
            &mut self, batch: &SourceBatch<'_>, sink: &mut CompactGraphSink, gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            let mut scratch = batch.rust_scratch(gov)?;
            let ext = self.0.extract_with_scratch(&batch.entry.rel_path, batch.bytes(), &mut scratch)?;
            let summary = crate::partition_driver::declaration_file(
                &ext.rel_path, &ext.module_name, &ext.body_fp,
            );
            let file = sink.emit_file(&summary, gov).map_err(compact_error)?;
            self.0.reset();
            crate::partition_driver::visit_borrowed_declarations(
                &ext.symbols, |symbol| symbol.key.as_str(), gov,
                |key, symbol, gov| {
                    let fingerprint = symbol.fingerprint.as_ref().map(Fingerprint::as_storage_string);
                    let fields = source_node_fields(&ext, symbol, fingerprint.as_deref());
                    sink.emit_node_fields(file, key, fields, gov).map_err(compact_error)
                },
            )
        }

        fn resolve_partition(
            &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink,
            _: &mut DependencySink, gov: &mut ResourceGovernor,
            mut cache_rows: Option<CacheRowVisitor<'_>>,
        ) -> Result<(), PublishError> {
            batches.process(self.kind(), gov, |batch, gov| {
                let mut scratch = batch.rust_scratch(gov)?;
                let ext = self.0.extract_with_scratch(&batch.entry.rel_path, batch.bytes(), &mut scratch)?;
                let _resolution = admit_swift_resolution(&ext, batch.bytes().len(), gov)?;
                let mut resolved = resolve_file_with_admission(&ext, false, Some(gov))?;
                sink.update_file(&resolved.summary, gov).map_err(compact_error)?;
                if let Some(capture) = cache_rows.as_deref_mut() {
                    let row = encode_cache_row_admitted(
                        &ext.rel_path, &ext, &resolved, &batches.inventory.swift_inventory, gov,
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
                self.0.reset();
                Ok(())
            })
        }
    }
}

pub(crate) use compact_driver::SwiftPartitionDriver;

pub(crate) fn emit_cached_swift_nodes(
    rows: &[HydratedPartitionFile],
    limits: priornoesis_storage::IrCacheLimits,
    sink: &mut crate::compact_ir::CompactGraphSink,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<(), crate::ir_cache::CompactCacheLoadError> {
    use crate::partition_driver::{compact_error, visit_borrowed_declarations};
    let current_header = (SW_IR_CACHE_FORMAT_VER, SWIFT_SEMANTICS_COMPAT_VER,
        SWIFT_GRAMMAR_EPOCH, SW_ADMISSION_POLICY_VER);
    let mut seen = None;
    for row in rows {
        if row.partition != "swift" || !is_swift_candidate_path(&row.rel_path) {
            return Err(IrCacheError::IncompatiblePartition(format!("invalid Swift cache path '{}'", row.rel_path)).into());
        }
        let parsed = {
            let parsed_bytes = row.parsed_payload_admitted(limits, gov)?;
            inspect_sw_header(&parsed_bytes)?
        };
        let resolved = {
            let resolved_bytes = row.resolved_payload_admitted(limits, gov)?;
            inspect_sw_header(&resolved_bytes)?
        };
        if parsed != resolved || seen.is_some_and(|header| header != parsed) {
            return Err(IrCacheError::Codec(format!("mixed SWIRV framing for '{}'", row.rel_path)).into());
        }
        seen = Some(parsed);
    }
    if seen.is_some_and(|header| header != current_header) {
        return Err(IrCacheError::IncompatiblePartition("incompatible Swift cache header".into()).into());
    }
    let mut decoded = 0usize;
    let mut inventory = None;
    for row in rows {
        {
            let bytes = row.parsed_payload_admitted(limits, gov)?;
            decoded = decoded.checked_add(bytes.len()).filter(|&total| {
                bytes.len() <= limits.max_blob_bytes && total <= limits.max_total_hydrated_bytes
            }).ok_or_else(|| IrCacheError::CapExceeded("Swift parsed cache exceeds byte cap".into()))?;
            crate::ir_cache::with_checked_cache_archive_gov::<SwParsedDto, _>(&bytes[SW_HEADER_LEN..], gov, "swift-cache-archive", |parsed, gov| {
                if parsed.rel_path.as_str() != row.rel_path || !parsed.is_admitted
                    || parsed.body_fp.as_str() != row.content_blake3 || parsed.body_fp.as_str() != row.body_fp
                {
                    return Err(IrCacheError::IncompatiblePartition(format!("invalid Swift admission metadata for '{}'", row.rel_path)).into());
                }
                // Each key check parses one key at a time into owned parts no
                // longer than the key itself.
                let longest = parsed.symbols.iter().map(|symbol| symbol.key.len()).max().unwrap_or(0);
                let _key_check = crate::ir_cache::admit_cache_working_set(gov, "swift-cached-key-check", &[(1, longest)])?;
                for symbol in parsed.symbols.iter() {
                    if SymbolKey::from_canonical_string(symbol.key.as_str()).is_none() {
                        return Err(IrCacheError::Codec(format!("invalid cached Swift SymbolKey '{}'", symbol.key.as_str())).into());
                    }
                }
                Ok(())
            })?;
        }
        let ((res, row_inventory), mut resolved_guard) = {
            let resolved_bytes = row.resolved_payload_admitted(limits, gov)?;
            decode_sw_resolved_admitted(&resolved_bytes, limits, &mut decoded, gov)?
        };
        if res.file_resolution_fp != row.file_resolution_fp || res.resolution_fp != row.resolution_fp {
            return Err(IrCacheError::IncompatiblePartition(format!("invalid Swift resolution metadata for '{}'", row.rel_path)).into());
        }
        if !res.file_deps.is_empty() || !res.waiter_keys.is_empty()
            || !row.expected_file_deps.is_empty() || !row.expected_waiter_keys.is_empty()
        {
            return Err(IrCacheError::Integrity(format!("invalid Swift file_deps/waiters for '{}'", row.rel_path)).into());
        }
        if let Some((old, _)) = &inventory {
            if old != &row_inventory {
                return Err(IrCacheError::Integrity(format!("mismatched Swift inventory for '{}'", row.rel_path)).into());
            }
        } else {
            let retained = sw_inventory_heap(&row_inventory)?;
            inventory = Some((row_inventory, resolved_guard.split_off(retained as u64)));
        }
        let file = sink.emit_file(&res.summary, gov).map_err(compact_error)?;
        visit_borrowed_declarations(
            &res.nodes, |node| node.canonical_key.as_str(), gov,
            |key, node, gov| sink.emit_node_fields(file, key, node.compact_fields(), gov).map_err(compact_error),
        )?;
    }
    Ok(())
}

pub(crate) fn emit_cached_swift_relationships(
    rows: &[HydratedPartitionFile],
    limits: priornoesis_storage::IrCacheLimits,
    sink: &mut crate::compact_ir::CompactGraphSink,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<(), crate::ir_cache::CompactCacheLoadError> {
    use crate::partition_driver::compact_error;
    let mut decoded = 0;
    for row in rows {
        let (mut res, _resolved_guard) = {
            let resolved_bytes = row.resolved_payload_admitted(limits, gov)?;
            let ((res, _), guard) = decode_sw_resolved_admitted(&resolved_bytes, limits, &mut decoded, gov)?;
            (res, guard)
        };
        res.edges.sort_unstable();
        res.edges.dedup();
        for edge in &res.edges {
            sink.emit_partition_edge(edge, gov).map_err(compact_error)?;
        }
        for reference in &res.unresolved {
            sink.emit_unresolved(reference, gov).map_err(compact_error)?;
        }
    }
    Ok(())
}

pub(crate) fn hydrate_cached_swift(
    rows: &[HydratedPartitionFile],
    limits: priornoesis_storage::IrCacheLimits,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<crate::compact_ir::CompactGraphStore, crate::ir_cache::CompactCacheLoadError> {
    use crate::compact_ir::{CompactGraphSink, CompactValidationError};
    use crate::ir_cache::CompactCacheLoadError;
    use crate::partition_driver::{compact_error, DependencySink};

    let mut sink = CompactGraphSink::new(gov).map_err(compact_error)?;
    emit_cached_swift_nodes(rows, limits, &mut sink, gov)?;
    sink.finalize_nodes(gov).map_err(compact_error)?;
    emit_cached_swift_relationships(rows, limits, &mut sink, gov)?;
    let store = DependencySink::new(gov)?.finish(sink)?;
    store.validate_invariants_direct(gov).map_err(|error| match error {
        CompactValidationError::Legacy(error) => CompactCacheLoadError::Cache(error.into()),
        CompactValidationError::Resource(error) => error.into(),
        CompactValidationError::InvalidReference => IrCacheError::Integrity("invalid compact Swift cache reference".into()).into(),
    })?;
    Ok(store)
}

pub(crate) fn resolve_cached_swift_edits(
    rows: &mut Vec<HydratedPartitionFile>,
    batches: &crate::partition_driver::SourceBatches<'_>,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<usize, crate::ir_cache::CompactCacheLoadError> {
    use crate::workspace_ir::PartitionKind;
    let previous = crate::ir_cache::rebuild_partition_rows(rows, batches, crate::workspace_ir::PartitionKind::Swift);
    let mut previous = previous.into_iter().peekable();
    let mut parser = crate::swift_lang::SwiftParser::default();
    let mut changed = 0;
    for entry in batches.entries(PartitionKind::Swift) {
        while previous.peek().is_some_and(|row| row.rel_path < entry.rel_path) {
            previous.next();
        }
        let old = previous.next_if(|row| row.rel_path == entry.rel_path);
        let unchanged = old.as_ref().is_some_and(|row| {
            let mut digest = [0; 32];
            hex::decode_to_slice(&row.content_blake3, &mut digest).is_ok() && digest == entry.content_blake3
        });
        if unchanged {
            let mut row = old.expect("matched Swift row exists");
            let (res, inventory, _resolved_guard) = {
                let resolved_bytes = row.resolved_payload_admitted(priornoesis_storage::IrCacheLimits::default(), gov)?;
                let unbounded = priornoesis_storage::IrCacheLimits {
                    max_blob_bytes: usize::MAX, max_total_hydrated_bytes: usize::MAX,
                    ..priornoesis_storage::IrCacheLimits::default()
                };
                let ((res, inventory), guard) = decode_sw_resolved_admitted(&resolved_bytes, unbounded, &mut 0, gov)?;
                (res, inventory, guard)
            };
            if inventory != batches.inventory.swift_inventory {
                let (payload, guard) =
                    encode_sw_resolved_admitted(&res, None, &batches.inventory.swift_inventory, gov)?;
                row.refresh_resolved_payload_admitted(payload, Some(guard), gov)?;
            }
            rows.push(row);
        } else {
            let batch = batches.read_batch(entry, gov)?;
            let mut scratch = batch.rust_scratch(gov)?;
            let ext = parser.extract_with_scratch(&entry.rel_path, batch.bytes(), &mut scratch)?;
            let _resolution = admit_swift_resolution(&ext, batch.bytes().len(), gov)?;
            let resolved = resolve_file_with_admission(&ext, false, Some(gov))?;
            rows.push(encode_cache_row_admitted(&ext.rel_path, &ext, &resolved, &batches.inventory.swift_inventory, gov)?.into_hydrated(gov)?);
            parser.reset();
            changed += 1;
        }
    }
    Ok(changed)
}

#[cfg(all(test, feature = "compact-test-support"))]
#[test]
fn s3d_swift_cache_rows_from_compact_resolution() {
    use crate::resource::{ResourceBudgetConfig, ResourceGovernor};
    use crate::scanner::{scan_workspace_inventory_with_options, ScanOptions};
    use crate::workspace_ir::WorkspaceGraphBuilder;

    let root = tempfile::tempdir().unwrap();
    let sources = BTreeMap::from([
        ("App.swift".to_owned(), b"import Foundation\nfunc make() -> Int { 1 }\nfunc run() -> Int { make() }\n".to_vec()),
    ]);
    for (path, source) in &sources {
        std::fs::write(root.path().join(path), source).unwrap();
    }
    let legacy = WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &sources, &BTreeMap::new(),
    ).unwrap();
    let opts = ScanOptions::default();
    let scan = scan_workspace_inventory_with_options(root.path(), &Default::default(), opts).unwrap();
    let mut governor = ResourceGovernor::new(ResourceBudgetConfig::default());
    let mut rows = Vec::new();
    let graph = crate::workspace_ir::WorkspaceGraphBuilder::build_compact_for_publish_with_cache(
        root.path(), &scan, opts.enabled_langs_mask, &mut governor,
        Some(&mut |row| { rows.push(row.unwrap().into_parts().0); true }),
    ).unwrap();
    rows.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));
    assert_eq!(rows, legacy.export_cache_snapshot().unwrap());
    assert_eq!(&graph.to_legacy_graph_ir_for_test().unwrap(), legacy.graph());
    drop(graph);
    assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
}
