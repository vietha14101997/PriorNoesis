//! Swift IR graph builder, same-file-only 6-family resolver (`SW-S1`, `SW-S3`, `SW-S4`,
//! `SW-S5a`, `SW-S6`, `SW-S8`), zero closed-world heuristics (`SW-B-F01`), and lossless `SWIRV` v1
//! per-file cache codec.

use crate::ast_v2::SWIFT_GRAMMAR_EPOCH;
use crate::ir::{
    EdgeProvenanceKind, FileInvalidationRecord, FileIrSummary, GraphIr, IncrementalUpdateReport,
    InvalidationReason, IrEdge, IrIdentityStability, IrInvariantError, IrNode,
    IrResolutionCompleteness, NodeIdentityKind, ReverseDependencyIndex, UnresolvedRefKind,
    UnresolvedRefReason, UnresolvedReference,
};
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
use crate::workspace_ir::LanguagePartition;
use crate::{FileCapability, RelationKind};
use priornoesis_symbol::{Fingerprint, SymbolKey};
use rkyv::rancor;
use std::collections::{BTreeMap, BTreeSet};

pub const SW_IR_CACHE_MAGIC: &[u8; 8] = b"SWIRV\0\0\0";
pub const SW_IR_CACHE_FORMAT_VER: u32 = 2;
pub const SW_ADMISSION_POLICY_VER: u32 = 1;
const SW_HEADER_LEN: usize = 24;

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
pub struct SwiftGraphBuilder {
    extractions: BTreeMap<String, SwiftFileExtraction>,
    per_file: BTreeMap<String, FileResolutionOutput>,
    inventory: SwiftPhysicalInventory,
    graph: GraphIr,
}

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
            let parsed_payload = encode_sw_parsed_v1(ext)?;
            let resolved_payload = encode_sw_resolved_v1(res, &self.inventory)?;
            out.push(ExportedPartitionFile {
                partition: "swift",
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

fn assemble_graph(per_file: &BTreeMap<String, FileResolutionOutput>) -> GraphIr {
    let mut graph = GraphIr::default();
    for (rel, out) in per_file {
        graph.files.insert(rel.clone(), out.summary.clone());
        for node in &out.nodes {
            graph.nodes.insert(node.canonical_key.clone(), std::sync::Arc::new(node.clone()));
        }
        graph.edges.extend(out.edges.iter().cloned().map(std::sync::Arc::new));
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

struct FileScope<'a> {
    ext: &'a SwiftFileExtraction,
    sym_by_key: BTreeMap<&'a str, &'a SwiftSymbol>,
    blocks_by_id: BTreeMap<usize, &'a SwiftLexicalBlock>,
    bindings_by_block: BTreeMap<usize, Vec<&'a SwiftLocalBinding>>,
    top_types_by_name: BTreeMap<&'a str, Vec<&'a SwiftSymbol>>,
    top_funcs_by_name: BTreeMap<&'a str, Vec<&'a SwiftSymbol>>,
    top_vars_by_name: BTreeMap<&'a str, Vec<&'a SwiftSymbol>>,
    nested_funcs_by_block_name: BTreeMap<(usize, &'a str), Vec<&'a SwiftSymbol>>,
    methods_by_owner_name: BTreeMap<(&'a str, &'a str), Vec<&'a SwiftSymbol>>,
    inits_by_owner: BTreeMap<&'a str, Vec<&'a SwiftSymbol>>,
}

impl<'a> FileScope<'a> {
    fn new(ext: &'a SwiftFileExtraction) -> Self {
        let mut sym_by_key = BTreeMap::new();
        let mut top_types_by_name: BTreeMap<&'a str, Vec<&'a SwiftSymbol>> = BTreeMap::new();
        let mut top_funcs_by_name: BTreeMap<&'a str, Vec<&'a SwiftSymbol>> = BTreeMap::new();
        let mut top_vars_by_name: BTreeMap<&'a str, Vec<&'a SwiftSymbol>> = BTreeMap::new();
        let mut nested_funcs_by_block_name: BTreeMap<(usize, &'a str), Vec<&'a SwiftSymbol>> =
            BTreeMap::new();
        let mut methods_by_owner_name: BTreeMap<(&'a str, &'a str), Vec<&'a SwiftSymbol>> =
            BTreeMap::new();
        let mut inits_by_owner: BTreeMap<&'a str, Vec<&'a SwiftSymbol>> = BTreeMap::new();

        for sym in &ext.symbols {
            sym_by_key.insert(sym.key.as_str(), sym);
            let is_top = sym.container.is_none() && sym.enclosing_block_id == 0;
            match sym.kind.as_str() {
                "struct" | "class" | "enum" | "actor" | "protocol" if is_top => {
                    top_types_by_name
                        .entry(sym.name.as_str())
                        .or_default()
                        .push(sym);
                }
                "variable" if is_top => {
                    top_vars_by_name
                        .entry(sym.name.as_str())
                        .or_default()
                        .push(sym);
                }
                "function" if is_top => {
                    top_funcs_by_name
                        .entry(sym.name.as_str())
                        .or_default()
                        .push(sym);
                }
                "function" => {
                    nested_funcs_by_block_name
                        .entry((sym.enclosing_block_id, sym.name.as_str()))
                        .or_default()
                        .push(sym);
                }
                "method" => {
                    if let Some(ref ok) = sym.owner_type_key {
                        methods_by_owner_name
                            .entry((ok.as_str(), sym.name.as_str()))
                            .or_default()
                            .push(sym);
                    }
                }
                "constructor" => {
                    if let Some(ref ok) = sym.owner_type_key {
                        inits_by_owner.entry(ok.as_str()).or_default().push(sym);
                    }
                }
                _ => {}
            }
        }

        let mut blocks_by_id = BTreeMap::new();
        for b in &ext.blocks {
            blocks_by_id.insert(b.id, b);
        }
        let mut bindings_by_block: BTreeMap<usize, Vec<&'a SwiftLocalBinding>> = BTreeMap::new();
        for lb in &ext.local_bindings {
            bindings_by_block.entry(lb.block_id).or_default().push(lb);
        }

        Self {
            ext,
            sym_by_key,
            blocks_by_id,
            bindings_by_block,
            top_types_by_name,
            top_funcs_by_name,
            top_vars_by_name,
            nested_funcs_by_block_name,
            methods_by_owner_name,
            inits_by_owner,
        }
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
            if let Some(blk) = self.blocks_by_id.get(&bid) {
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
            cur = self.blocks_by_id.get(&bid).and_then(|b| b.parent_id);
        }
        false
    }

    fn enclosing_type_member_callable(&self, call: &SwiftCallSite) -> Option<&'a SwiftSymbol> {
        let owner_ty_key = call.enclosing_type_key.as_deref()?;
        let mut cur = Some(call.block_id);
        while let Some(bid) = cur {
            let blk = self.blocks_by_id.get(&bid)?;
            if !blk.in_callable_scope {
                break;
            }
            if let Some(ref ckey) = blk.owner_callable_key {
                if let Some(&sym) = self.sym_by_key.get(ckey.as_str()) {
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
            let Some(blk) = self.blocks_by_id.get(&bid) else {
                break;
            };
            if let Some(ref ckey) = blk.owner_callable_key {
                if let Some(sym) = self.sym_by_key.get(ckey.as_str()) {
                    if sym.generic_param_names.iter().any(|g| g == name) {
                        return true;
                    }
                }
            }
            if let Some(ref tkey) = blk.owner_type_key {
                if let Some(sym) = self.sym_by_key.get(tkey.as_str()) {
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

fn declaration_nodes(ext: &SwiftFileExtraction) -> Vec<IrNode> {
    ext
        .symbols
        .iter()
        .map(|s| IrNode {
            canonical_key: s.key.clone(),
            file_path: ext.rel_path.clone(),
            module_name: ext.module_name.clone(),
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

fn resolve_file(ext: &SwiftFileExtraction) -> FileResolutionOutput {
    resolve_file_with_admission(ext, None).expect("unmetered Swift resolution")
}

fn resolve_file_with_admission(
    ext: &SwiftFileExtraction,
    mut admission: Option<&mut crate::partition_driver::ResolverOutputAdmission>,
) -> Result<FileResolutionOutput, crate::resource::ResourceBudgetError> {
    use crate::partition_driver::ResolverOutputAdmission;
    let mut edges = Vec::new();
    let mut unresolved = Vec::new();
    let file_deps = BTreeSet::new();
    let waiter_keys = BTreeSet::new();

    for imp in &ext.imports {
        ResolverOutputAdmission::record_step(&mut admission, &edges, &unresolved)?;
        unresolved.push(UnresolvedReference {
            file: ext.rel_path.clone(),
            enclosing_symbol: None,
            line: imp.line,
            kind: UnresolvedRefKind::Import,
            raw_target: imp.raw_module.clone(),
            reason: UnresolvedRefReason::ExternalOrMissingModule,
        });
    }

    ResolverOutputAdmission::record_step(&mut admission, &edges, &unresolved)?;
    let scope = FileScope::new(ext);
    let mut resolved_superclass_by_sub: BTreeMap<String, &SwiftSymbol> = BTreeMap::new();

    if ext.parse_status != SwiftParseStatus::Failed {
        for inh in &ext.inheritance_entries {
            resolve_inheritance_entry(inh, &scope, &mut edges, &mut unresolved, &mut resolved_superclass_by_sub);
            ResolverOutputAdmission::record_step(&mut admission, &edges, &unresolved)?;
        }
        for call in &ext.call_sites {
            resolve_call_site(call, &scope, &resolved_superclass_by_sub, &mut edges, &mut unresolved);
            ResolverOutputAdmission::record_step(&mut admission, &edges, &unresolved)?;
        }
    }

    let nodes = declaration_nodes(ext);

    let completeness = if !unresolved.is_empty()
        || ext.parse_error_count > 0
        || ext.file_has_unclosed_cfg
        || ext.parse_status != SwiftParseStatus::Ok
    {
        IrResolutionCompleteness::ConservativeApproximate
    } else {
        IrResolutionCompleteness::Complete
    };

    unresolved.sort();
    unresolved.dedup();
    let file_resolution_fp = compute_file_res_fp(ext, &nodes, &edges, &unresolved, completeness);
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
    inh: &SwiftInheritanceEntry,
    scope: &FileScope<'a>,
    edges: &mut Vec<IrEdge>,
    unresolved: &mut Vec<UnresolvedReference>,
    resolved_superclass_by_sub: &mut BTreeMap<String, &'a SwiftSymbol>,
) {
    let push_unres = |reason: UnresolvedRefReason, unresolved: &mut Vec<UnresolvedReference>| {
        unresolved.push(UnresolvedReference {
            file: scope.ext.rel_path.clone(),
            enclosing_symbol: Some(inh.owner_key.clone()),
            line: inh.line,
            kind: UnresolvedRefKind::Inheritance,
            raw_target: inh.raw_target.clone(),
            reason,
        });
    };

    if inh.cfg_guarded || scope.ext.file_has_unclosed_cfg {
        push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved);
        return;
    }
    if !scope.ext.imports.is_empty() {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "imports present in same-file Swift unit".to_string(),
            },
            unresolved,
        );
        return;
    }
    let Some(cands) = scope.top_types_by_name.get(inh.raw_target.as_str()) else {
        push_unres(UnresolvedRefReason::UnboundName, unresolved);
        return;
    };
    if cands.len() > 1 {
        let mut keys: Vec<String> = cands.iter().map(|c| c.key.clone()).collect();
        keys.sort();
        push_unres(
            UnresolvedRefReason::AmbiguousTarget { candidates: keys },
            unresolved,
        );
        return;
    }
    let target = cands[0];
    if target.cfg_guarded {
        push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved);
        return;
    }
    if !target.effective_file_local {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "declaration lacks file-local private/fileprivate scope proof".to_string(),
            },
            unresolved,
        );
        return;
    }
    if target.identity_stability == IrIdentityStability::SnapshotOrdinalOnly {
        push_unres(
            UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                candidates: vec![target.key.clone()],
            },
            unresolved,
        );
        return;
    }

    let prov = match (inh.owner_kind.as_str(), target.kind.as_str()) {
        ("protocol", "protocol") => EdgeProvenanceKind::InterfaceExtends,
        ("class", "class") => {
            resolved_superclass_by_sub.insert(inh.owner_key.clone(), target);
            EdgeProvenanceKind::ExplicitClassBase
        }
        ("class", "protocol") => EdgeProvenanceKind::ImplementsInterface,
        _ => {
            push_unres(UnresolvedRefReason::UnboundName, unresolved);
            return;
        }
    };

    edges.push(IrEdge::new(
        inh.owner_key.clone(),
        target.key.clone(),
        RelationKind::Inherits,
        prov,
        scope.ext.rel_path.clone(),
        inh.line,
        vec![format!("SW-S8:{}:{}", inh.owner_kind, inh.raw_target)],
    ));
}

fn resolve_call_site<'a>(
    call: &SwiftCallSite,
    scope: &FileScope<'a>,
    resolved_superclass_by_sub: &BTreeMap<String, &'a SwiftSymbol>,
    edges: &mut Vec<IrEdge>,
    unresolved: &mut Vec<UnresolvedReference>,
) {
    let push_unres = |reason: UnresolvedRefReason, unresolved: &mut Vec<UnresolvedReference>| {
        unresolved.push(UnresolvedReference {
            file: scope.ext.rel_path.clone(),
            enclosing_symbol: Some(call.enclosing_symbol.clone()),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_target.clone(),
            reason,
        });
    };

    // S2 + argument structure fail-closed gate BEFORE any candidate lookup or selection.
    if call.has_trailing_closure || call.has_unsupported_args {
        if call.cfg_guarded || scope.ext.file_has_unclosed_cfg {
            push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved);
        } else {
            push_unres(UnresolvedRefReason::UnboundName, unresolved);
        }
        return;
    }

    match &call.form {
        SwiftCallForm::DirectUnqualified { callee_name } => {
            resolve_direct_unqualified(call, callee_name, scope, edges, unresolved);
        }
        SwiftCallForm::TypeOrModuleQualified {
            qualifier,
            member_name,
        } => {
            resolve_type_qualified(call, qualifier, member_name, scope, edges, unresolved);
        }
        SwiftCallForm::SelfMethod { member_name } => {
            resolve_self_method(call, member_name, scope, edges, unresolved);
        }
        SwiftCallForm::SuperMethod { member_name } => {
            resolve_super_method(
                call,
                member_name,
                scope,
                resolved_superclass_by_sub,
                edges,
                unresolved,
            );
        }
        SwiftCallForm::SelfInit | SwiftCallForm::SuperInit => {
            push_unres(UnresolvedRefReason::UnboundName, unresolved);
        }
        SwiftCallForm::DynamicMember { .. } => {
            push_unres(UnresolvedRefReason::DynamicReceiver, unresolved);
        }
    }
}

fn resolve_direct_unqualified(
    call: &SwiftCallSite,
    callee_name: &str,
    scope: &FileScope<'_>,
    edges: &mut Vec<IrEdge>,
    unresolved: &mut Vec<UnresolvedReference>,
) {
    let push_unres = |reason: UnresolvedRefReason, unresolved: &mut Vec<UnresolvedReference>| {
        unresolved.push(UnresolvedReference {
            file: scope.ext.rel_path.clone(),
            enclosing_symbol: Some(call.enclosing_symbol.clone()),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_target.clone(),
            reason,
        });
    };

    // Walk ONLY the enclosing callable's lexical blocks (`blk.in_callable_scope == true`)
    // for Form B nested func OR local binding / unmodeled-binding shadowing (`S3` + `S4`).
    let mut cur_bid = Some(call.block_id);
    while let Some(bid) = cur_bid {
        let Some(blk) = scope.blocks_by_id.get(&bid) else {
            break;
        };
        if !blk.in_callable_scope {
            break;
        }
        if blk
            .unmodeled_binding_after_byte
            .is_some_and(|off| off <= call.byte_offset)
        {
            push_unres(UnresolvedRefReason::DynamicCallee, unresolved);
            return;
        }
        if let Some(list) = scope.bindings_by_block.get(&bid) {
            if list
                .iter()
                .any(|b| b.name == callee_name && b.decl_start_byte < call.byte_offset)
            {
                push_unres(UnresolvedRefReason::DynamicCallee, unresolved);
                return;
            }
        }
        if let Some(nested) = scope.nested_funcs_by_block_name.get(&(bid, callee_name)) {
            if !nested.is_empty() {
                let declared_before: Vec<&SwiftSymbol> = nested
                    .iter()
                    .copied()
                    .filter(|s| s.header_start_byte < call.byte_offset)
                    .collect();
                if !declared_before.is_empty() && declared_before.len() == nested.len() {
                    resolve_callable_candidates(
                        call,
                        &declared_before,
                        EdgeProvenanceKind::LexicalDirectCall,
                        false, // Form B is already lexically owned by same callable
                        scope,
                        edges,
                        unresolved,
                        "SW-S1b",
                    );
                } else {
                    push_unres(UnresolvedRefReason::UnboundName, unresolved);
                }
                return;
            }
        }
        cur_bid = blk.parent_id;
    }

    // S4: Unqualified calls inside a nominal type or extension MUST NOT fall back to
    // top-level file targets when member lookup is unproved.
    if call.enclosing_type_key.is_some() {
        if call.cfg_guarded || scope.ext.file_has_unclosed_cfg {
            push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved);
        } else {
            push_unres(UnresolvedRefReason::DynamicReceiver, unresolved);
        }
        return;
    }

    // Check top-level variable shadowing in file
    if scope.top_vars_by_name.contains_key(callee_name) {
        push_unres(UnresolvedRefReason::DynamicCallee, unresolved);
        return;
    }

    // SW-S6 nominal primary initializer call: `TypeName(args...)`
    if let Some(type_cands) = scope.top_types_by_name.get(callee_name) {
        resolve_nominal_initializer(call, type_cands, scope, edges, unresolved);
        return;
    }

    // SW-S1 Form A top-level file-local `private`/`fileprivate` function
    let Some(func_cands) = scope.top_funcs_by_name.get(callee_name) else {
        push_unres(UnresolvedRefReason::UnboundName, unresolved);
        return;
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
    );
}

fn resolve_nominal_initializer(
    call: &SwiftCallSite,
    type_cands: &[&SwiftSymbol],
    scope: &FileScope<'_>,
    edges: &mut Vec<IrEdge>,
    unresolved: &mut Vec<UnresolvedReference>,
) {
    let push_unres = |reason: UnresolvedRefReason, unresolved: &mut Vec<UnresolvedReference>| {
        unresolved.push(UnresolvedReference {
            file: scope.ext.rel_path.clone(),
            enclosing_symbol: Some(call.enclosing_symbol.clone()),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_target.clone(),
            reason,
        });
    };

    if call.cfg_guarded || scope.ext.file_has_unclosed_cfg {
        push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved);
        return;
    }
    if !scope.ext.imports.is_empty() {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "imports present in same-file Swift unit".to_string(),
            },
            unresolved,
        );
        return;
    }
    if type_cands.len() > 1 {
        let mut c: Vec<String> = type_cands.iter().map(|t| t.key.clone()).collect();
        c.sort();
        push_unres(UnresolvedRefReason::AmbiguousTarget { candidates: c }, unresolved);
        return;
    }
    let ty = type_cands[0];
    if !matches!(ty.kind.as_str(), "struct" | "class") {
        push_unres(UnresolvedRefReason::UnboundName, unresolved);
        return;
    }
    if ty.cfg_guarded {
        push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved);
        return;
    }
    if ty.is_generic || ty.enclosing_is_generic {
        push_unres(UnresolvedRefReason::UnboundName, unresolved);
        return;
    }
    if !ty.effective_file_local {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "declaration lacks file-local private/fileprivate scope proof".to_string(),
            },
            unresolved,
        );
        return;
    }
    if scope.ext.local_extension_targets.contains(ty.name.as_str()) {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "local extension present on Swift type".to_string(),
            },
            unresolved,
        );
        return;
    }

    let Some(inits) = scope.inits_by_owner.get(ty.key.as_str()) else {
        // SW-S6 rule: never synthesize memberwise struct init!
        push_unres(UnresolvedRefReason::UnboundName, unresolved);
        return;
    };

    let caller_params = caller_param_specs(call, scope);
    let mut matched = Vec::new();
    let mut unknowns = Vec::new();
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
        match classify_callable_applicability(init_sym, call, &caller_params, scope) {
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
    );
}

fn resolve_type_qualified(
    call: &SwiftCallSite,
    qualifier: &str,
    member_name: &str,
    scope: &FileScope<'_>,
    edges: &mut Vec<IrEdge>,
    unresolved: &mut Vec<UnresolvedReference>,
) {
    let push_unres = |reason: UnresolvedRefReason, unresolved: &mut Vec<UnresolvedReference>| {
        unresolved.push(UnresolvedReference {
            file: scope.ext.rel_path.clone(),
            enclosing_symbol: Some(call.enclosing_symbol.clone()),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_target.clone(),
            reason,
        });
    };

    // Instance variables/parameters (`t.inst()`, `a.work()`) defer (`SW-S2` / `SW-S7`) -> DynamicReceiver
    if scope.has_local_binding_in_chain(call.block_id, None, qualifier, call.byte_offset)
        || scope.top_vars_by_name.contains_key(qualifier)
    {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved);
        return;
    }

    if call.cfg_guarded || scope.ext.file_has_unclosed_cfg {
        push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved);
        return;
    }

    let Some(type_cands) = scope.top_types_by_name.get(qualifier) else {
        push_unres(UnresolvedRefReason::UnboundName, unresolved);
        return;
    };
    if !scope.ext.imports.is_empty() {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "imports present in same-file Swift unit".to_string(),
            },
            unresolved,
        );
        return;
    }
    if type_cands.len() > 1 {
        let mut c: Vec<String> = type_cands.iter().map(|t| t.key.clone()).collect();
        c.sort();
        push_unres(UnresolvedRefReason::AmbiguousTarget { candidates: c }, unresolved);
        return;
    }
    let ty = type_cands[0];
    if !matches!(ty.kind.as_str(), "struct" | "enum" | "class") {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved);
        return;
    }
    if ty.cfg_guarded {
        push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved);
        return;
    }
    if ty.is_generic || ty.enclosing_is_generic {
        push_unres(UnresolvedRefReason::UnboundName, unresolved);
        return;
    }
    if !ty.effective_file_local {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "declaration lacks file-local private/fileprivate scope proof".to_string(),
            },
            unresolved,
        );
        return;
    }
    if scope.ext.local_extension_targets.contains(ty.name.as_str()) {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "local extension present on Swift type".to_string(),
            },
            unresolved,
        );
        return;
    }

    let Some(methods) = scope
        .methods_by_owner_name
        .get(&(ty.key.as_str(), member_name))
    else {
        push_unres(UnresolvedRefReason::UnboundName, unresolved);
        return;
    };

    let caller_params = caller_param_specs(call, scope);
    let mut matched = Vec::new();
    let mut unknowns = Vec::new();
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
        match classify_callable_applicability(m, call, &caller_params, scope) {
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
    );
}

fn resolve_self_method(
    call: &SwiftCallSite,
    member_name: &str,
    scope: &FileScope<'_>,
    edges: &mut Vec<IrEdge>,
    unresolved: &mut Vec<UnresolvedReference>,
) {
    let push_unres = |reason: UnresolvedRefReason, unresolved: &mut Vec<UnresolvedReference>| {
        unresolved.push(UnresolvedReference {
            file: scope.ext.rel_path.clone(),
            enclosing_symbol: Some(call.enclosing_symbol.clone()),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_target.clone(),
            reason,
        });
    };

    if call.cfg_guarded || scope.ext.file_has_unclosed_cfg {
        push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved);
        return;
    }
    let Some(ref owner_key) = call.enclosing_type_key else {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved);
        return;
    };
    let Some(&owner_ty) = scope.sym_by_key.get(owner_key.as_str()) else {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved);
        return;
    };
    if !matches!(owner_ty.kind.as_str(), "struct" | "enum" | "class") {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved);
        return;
    }
    // S3 + S5: reject rebound `self` (e.g. `[weak self]`) or non-instance enclosing contexts (`static`/`class`).
    if scope.has_local_binding_in_chain(call.block_id, None, "self", call.byte_offset) {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved);
        return;
    }
    let Some(encl_member) = scope.enclosing_type_member_callable(call) else {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved);
        return;
    };
    if !matches!(
        encl_member.dispatch,
        Some(SwiftCallableDispatch::NormalMethod)
            | Some(SwiftCallableDispatch::FinalMethod)
            | Some(SwiftCallableDispatch::Constructor)
    ) {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved);
        return;
    }
    if !scope.ext.imports.is_empty() {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "imports present in same-file Swift unit".to_string(),
            },
            unresolved,
        );
        return;
    }
    if !owner_ty.effective_file_local {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "declaration lacks file-local private/fileprivate scope proof".to_string(),
            },
            unresolved,
        );
        return;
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
        );
        return;
    }

    let Some(methods) = scope
        .methods_by_owner_name
        .get(&(owner_ty.key.as_str(), member_name))
    else {
        push_unres(UnresolvedRefReason::UnboundName, unresolved);
        return;
    };

    let caller_params = caller_param_specs(call, scope);
    let mut matched = Vec::new();
    let mut unknowns = Vec::new();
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
        match classify_callable_applicability(m, call, &caller_params, scope) {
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
    );
}

fn resolve_super_method<'a>(
    call: &SwiftCallSite,
    member_name: &str,
    scope: &FileScope<'a>,
    resolved_superclass_by_sub: &BTreeMap<String, &'a SwiftSymbol>,
    edges: &mut Vec<IrEdge>,
    unresolved: &mut Vec<UnresolvedReference>,
) {
    let push_unres = |reason: UnresolvedRefReason, unresolved: &mut Vec<UnresolvedReference>| {
        unresolved.push(UnresolvedReference {
            file: scope.ext.rel_path.clone(),
            enclosing_symbol: Some(call.enclosing_symbol.clone()),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_target.clone(),
            reason,
        });
    };

    if call.cfg_guarded || scope.ext.file_has_unclosed_cfg {
        push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved);
        return;
    }
    let Some(ref sub_key) = call.enclosing_type_key else {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved);
        return;
    };
    // S3 + S5: reject rebound `self` or `super.m()` inside `static`/`class`/`final class` callable contexts.
    if scope.has_local_binding_in_chain(call.block_id, None, "self", call.byte_offset) {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved);
        return;
    }
    let Some(encl_member) = scope.enclosing_type_member_callable(call) else {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved);
        return;
    };
    if !matches!(
        encl_member.dispatch,
        Some(SwiftCallableDispatch::NormalMethod)
            | Some(SwiftCallableDispatch::FinalMethod)
            | Some(SwiftCallableDispatch::Constructor)
    ) {
        push_unres(UnresolvedRefReason::DynamicReceiver, unresolved);
        return;
    }
    let Some(&super_ty) = resolved_superclass_by_sub.get(sub_key.as_str()) else {
        push_unres(UnresolvedRefReason::UnboundName, unresolved);
        return;
    };
    if !scope.ext.imports.is_empty() {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "imports present in same-file Swift unit".to_string(),
            },
            unresolved,
        );
        return;
    }
    if !super_ty.effective_file_local {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "declaration lacks file-local private/fileprivate scope proof".to_string(),
            },
            unresolved,
        );
        return;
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
        );
        return;
    }

    let Some(methods) = scope
        .methods_by_owner_name
        .get(&(super_ty.key.as_str(), member_name))
    else {
        push_unres(UnresolvedRefReason::UnboundName, unresolved);
        return;
    };

    let caller_params = caller_param_specs(call, scope);
    let mut matched = Vec::new();
    let mut unknowns = Vec::new();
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
        match classify_callable_applicability(m, call, &caller_params, scope) {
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
    );
}

#[allow(clippy::too_many_arguments)]
fn resolve_callable_candidates(
    call: &SwiftCallSite,
    cands: &[&SwiftSymbol],
    provenance: EdgeProvenanceKind,
    require_file_local: bool,
    scope: &FileScope<'_>,
    edges: &mut Vec<IrEdge>,
    unresolved: &mut Vec<UnresolvedReference>,
    tag: &'static str,
) {
    let push_unres = |reason: UnresolvedRefReason, unresolved: &mut Vec<UnresolvedReference>| {
        unresolved.push(UnresolvedReference {
            file: scope.ext.rel_path.clone(),
            enclosing_symbol: Some(call.enclosing_symbol.clone()),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_target.clone(),
            reason,
        });
    };

    if call.cfg_guarded || scope.ext.file_has_unclosed_cfg {
        push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved);
        return;
    }
    if !scope.ext.imports.is_empty() {
        push_unres(
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "imports present in same-file Swift unit".to_string(),
            },
            unresolved,
        );
        return;
    }

    // 3-state applicability classification (`SW-C-R01`):
    // - `ProvenInapplicable` candidates are excluded cleanly without blocking siblings.
    // - `UnknownOrUnsupported` competing candidates in the winning scope ALWAYS block resolution.
    let caller_params = caller_param_specs(call, scope);
    let mut matched = Vec::new();
    let mut unknowns = Vec::new();
    for &c in cands {
        let non_file_local_reason = || UnresolvedRefReason::UnsupportedBuildConfig {
            detail: "declaration lacks file-local private/fileprivate scope proof".to_string(),
        };
        match classify_callable_applicability(c, call, &caller_params, scope) {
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

    emit_3state_resolution_outcome(call, &matched, &unknowns, provenance, scope, edges, unresolved, tag);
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
    edges: &mut Vec<IrEdge>,
    unresolved: &mut Vec<UnresolvedReference>,
    tag: &'static str,
) {
    let push_unres = |reason: UnresolvedRefReason, unresolved: &mut Vec<UnresolvedReference>| {
        unresolved.push(UnresolvedReference {
            file: scope.ext.rel_path.clone(),
            enclosing_symbol: Some(call.enclosing_symbol.clone()),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_target.clone(),
            reason,
        });
    };

    if unknowns
        .iter()
        .any(|(_, r)| matches!(r, UnresolvedRefReason::MacroOrCfgUnsupported))
    {
        push_unres(UnresolvedRefReason::MacroOrCfgUnsupported, unresolved);
        return;
    }

    if matched.is_empty() && unknowns.is_empty() {
        push_unres(UnresolvedRefReason::UnboundName, unresolved);
        return;
    }

    if !unknowns.is_empty() {
        if let Some((_, reason)) = unknowns
            .iter()
            .find(|(_, r)| matches!(r, UnresolvedRefReason::UnsupportedBuildConfig { .. }))
        {
            push_unres(reason.clone(), unresolved);
            return;
        }
        if unknowns
            .iter()
            .any(|(_, r)| matches!(r, UnresolvedRefReason::DynamicCallee))
        {
            push_unres(UnresolvedRefReason::DynamicCallee, unresolved);
            return;
        }
        if unknowns
            .iter()
            .any(|(_, r)| matches!(r, UnresolvedRefReason::DynamicReceiver))
        {
            push_unres(UnresolvedRefReason::DynamicReceiver, unresolved);
            return;
        }
        let mut candidates: BTreeSet<String> = BTreeSet::new();
        for m in matched {
            candidates.insert(m.key.clone());
        }
        for (u, _) in unknowns {
            candidates.insert(u.key.clone());
        }
        if candidates.len() >= 2 {
            push_unres(
                UnresolvedRefReason::AmbiguousTarget {
                    candidates: candidates.into_iter().collect(),
                },
                unresolved,
            );
            return;
        }
        push_unres(unknowns[0].1.clone(), unresolved);
        return;
    }

    emit_callable_match_outcome(call, matched, provenance, scope, edges, unresolved, tag);
}

fn emit_callable_match_outcome(
    call: &SwiftCallSite,
    matched: &[&SwiftSymbol],
    provenance: EdgeProvenanceKind,
    scope: &FileScope<'_>,
    edges: &mut Vec<IrEdge>,
    unresolved: &mut Vec<UnresolvedReference>,
    tag: &'static str,
) {
    let push_unres = |reason: UnresolvedRefReason, unresolved: &mut Vec<UnresolvedReference>| {
        unresolved.push(UnresolvedReference {
            file: scope.ext.rel_path.clone(),
            enclosing_symbol: Some(call.enclosing_symbol.clone()),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_target.clone(),
            reason,
        });
    };

    if matched.is_empty() {
        push_unres(UnresolvedRefReason::UnboundName, unresolved);
        return;
    }
    if matched.len() > 1 {
        let mut keys: Vec<String> = matched.iter().map(|m| m.key.clone()).collect();
        keys.sort();
        push_unres(
            UnresolvedRefReason::AmbiguousTarget { candidates: keys },
            unresolved,
        );
        return;
    }
    let target = matched[0];
    if target.identity_stability == IrIdentityStability::SnapshotOrdinalOnly {
        push_unres(
            UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                candidates: vec![target.key.clone()],
            },
            unresolved,
        );
        return;
    }
    edges.push(IrEdge::new(
        call.enclosing_symbol.clone(),
        target.key.clone(),
        RelationKind::Calls,
        provenance,
        scope.ext.rel_path.clone(),
        call.line,
        vec![format!("{tag}:{}", call.raw_target)],
    ));
}

#[derive(Debug, Clone, Copy)]
struct CallerParamEntry<'a> {
    spec: &'a SwiftParamSpec,
    caller_sym: &'a SwiftSymbol,
    fn_block_id: usize,
    fn_header_start_byte: usize,
}

fn caller_param_specs<'a>(
    call: &SwiftCallSite,
    scope: &FileScope<'a>,
) -> Vec<CallerParamEntry<'a>> {
    let mut out = Vec::new();
    let mut cur = Some(call.block_id);
    while let Some(bid) = cur {
        if let Some(blk) = scope.blocks_by_id.get(&bid) {
            if let Some(ref ckey) = blk.owner_callable_key {
                if let Some(&sym) = scope.sym_by_key.get(ckey.as_str()) {
                    for spec in &sym.params {
                        out.push(CallerParamEntry {
                            spec,
                            caller_sym: sym,
                            fn_block_id: bid,
                            fn_header_start_byte: sym.header_start_byte,
                        });
                    }
                }
            }
            cur = blk.parent_id;
        } else {
            break;
        }
    }
    out
}

fn classify_callable_applicability(
    cand: &SwiftSymbol,
    call: &SwiftCallSite,
    caller_params: &[CallerParamEntry<'_>],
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
        match arg_matches_param_type(&a.kind, &p.norm_type, cand, call, caller_params, scope) {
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
    caller_params: &[CallerParamEntry<'a>],
    scope: &FileScope<'_>,
) -> Option<CallerParamEntry<'a>> {
    // Find nearest parameter entry and verify no local binding or unmodeled binding shadows it.
    let entry = *caller_params
        .iter()
        .find(|e| e.spec.internal_name.as_deref() == Some(ident))?;
    let mut cur = Some(call.block_id);
    while let Some(bid) = cur {
        if let Some(blk) = scope.blocks_by_id.get(&bid) {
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
        cur = scope.blocks_by_id.get(&bid).and_then(|b| b.parent_id);
    }
    Some(entry)
}

fn arg_matches_param_type(
    kind: &SwiftArgKind,
    norm_type: &str,
    cand: &SwiftSymbol,
    call: &SwiftCallSite,
    caller_params: &[CallerParamEntry<'_>],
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
            let Some(entry) = resolve_ident_param_entry(ident, call, caller_params, scope) else {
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

fn compute_file_res_fp(
    ext: &SwiftFileExtraction,
    nodes: &[IrNode],
    edges: &[IrEdge],
    unresolved: &[UnresolvedReference],
    completeness: IrResolutionCompleteness,
) -> String {
    // Exclude body_fp / ast_v2_fp to preserve body-only edit invariance (SW-M01 / SW-M08).
    let mut h = blake3::Hasher::new();
    h.update(b"swift-res-fp-v1\0");
    hash_fp_str(&mut h, &ext.rel_path);
    hash_fp_str(&mut h, ext.parse_status.as_str());
    h.update(&[match completeness {
        IrResolutionCompleteness::Complete => 0u8,
        IrResolutionCompleteness::ConservativeApproximate => 1u8,
    }]);

    let mut sorted_nodes: Vec<(&str, u8, u8)> = nodes
        .iter()
        .map(|n| {
            (
                n.canonical_key.as_str(),
                if n.identity_stability == IrIdentityStability::SnapshotOrdinalOnly {
                    1u8
                } else {
                    0u8
                },
                u8::from(n.has_parse_error),
            )
        })
        .collect();
    sorted_nodes.sort();
    h.update(&(sorted_nodes.len() as u64).to_le_bytes());
    for (ck, is_ord, has_err) in sorted_nodes {
        hash_fp_str(&mut h, ck);
        h.update(&[is_ord, has_err]);
    }

    let mut sorted_edges: Vec<&IrEdge> = edges.iter().collect();
    sorted_edges.sort();
    h.update(&(sorted_edges.len() as u64).to_le_bytes());
    for e in sorted_edges {
        hash_fp_str(&mut h, &e.src);
        hash_fp_str(&mut h, &e.dst);
        h.update(&[e.relation as u8, e.confidence as u8]);
        hash_prov_kind(&mut h, e.provenance.kind);
        hash_fp_str(&mut h, &e.provenance.site_file);
        h.update(&e.provenance.site_line.to_le_bytes());
        h.update(&(e.provenance.evidence.len() as u64).to_le_bytes());
        for ev in &e.provenance.evidence {
            hash_fp_str(&mut h, ev);
        }
    }

    let mut sorted_unres: Vec<&UnresolvedReference> = unresolved.iter().collect();
    sorted_unres.sort();
    sorted_unres.dedup();
    h.update(&(sorted_unres.len() as u64).to_le_bytes());
    for u in sorted_unres {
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
    hex::encode(h.finalize().as_bytes())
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

#[derive(rkyv::Archive, rkyv::Deserialize, rkyv::Serialize)]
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

fn encode_sw_parsed_v1(ext: &SwiftFileExtraction) -> Result<Vec<u8>, IrCacheError> {
    let dto = ext_to_dto(ext);
    let raw = rkyv::to_bytes::<rancor::Error>(&dto)
        .map_err(|e| IrCacheError::Codec(format!("SWIRV parsed serialize failed: {e}")))?;
    Ok(frame_sw_blob(&raw))
}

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

fn encode_sw_resolved_v1(
    res: &FileResolutionOutput,
    inv: &SwiftPhysicalInventory,
) -> Result<Vec<u8>, IrCacheError> {
    let dto = res_to_dto(res, inv);
    let raw = rkyv::to_bytes::<rancor::Error>(&dto)
        .map_err(|e| IrCacheError::Codec(format!("SWIRV resolved serialize failed: {e}")))?;
    Ok(frame_sw_blob(&raw))
}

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

fn res_to_dto(res: &FileResolutionOutput, inv: &SwiftPhysicalInventory) -> SwResolvedDto {
    SwResolvedDto {
        nodes: res
            .nodes
            .iter()
            .map(|n| SwIrNodeDto {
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
                is_ordinal: n.identity_stability == IrIdentityStability::SnapshotOrdinalOnly,
                has_parse_error: n.has_parse_error,
                ast_v2_fp: n.ast_v2_fp.clone(),
                resolution_fp: n.resolution_fp.clone(),
            })
            .collect(),
        edges: res
            .edges
            .iter()
            .map(|e| SwIrEdgeDto {
                src: e.src.clone(),
                dst: e.dst.clone(),
                rel_tag: if e.relation == RelationKind::Calls { 0 } else { 1 },
                prov_tag: match e.provenance.kind {
                    EdgeProvenanceKind::LexicalDirectCall => 0,
                    EdgeProvenanceKind::ModuleQualifiedCall => 1,
                    EdgeProvenanceKind::SelfDirectMethodCall => 2,
                    EdgeProvenanceKind::SuperMethodDispatch => 3,
                    EdgeProvenanceKind::ExplicitClassBase => 4,
                    EdgeProvenanceKind::InterfaceExtends => 5,
                    EdgeProvenanceKind::ImplementsInterface => 6,
                    _ => 0,
                },
                site_file: e.provenance.site_file.clone(),
                site_line: e.provenance.site_line,
                evidence: e.provenance.evidence.clone(),
            })
            .collect(),
        unresolved: res
            .unresolved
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
    let nodes: Vec<IrNode> = d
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
            identity_stability: if n.is_ordinal {
                IrIdentityStability::SnapshotOrdinalOnly
            } else {
                IrIdentityStability::DurableCanonical
            },
            has_parse_error: n.has_parse_error,
            ast_v2_fp: n.ast_v2_fp,
            resolution_fp: n.resolution_fp,
            docstring: None,
        })
        .collect();

    let edges: Vec<IrEdge> = d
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
            IrEdge::new(e.src, e.dst, rel, prov, e.site_file, e.site_line, e.evidence)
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

mod compact_driver {
    use super::*;
    use crate::compact_ir::CompactGraphSink;
    use crate::partition_driver::{
        add_work, admit_working_set, compact_error, DependencySink,
        LanguagePartitionDriver, ResolverOutputAdmission, SourceBatch, SourceBatches, RESOLVER_ROW_WIDTH,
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
            crate::partition_driver::emit_declaration_nodes(file, declaration_nodes(&ext), sink, gov)
        }

        fn resolve_partition(
            &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink,
            _: &mut DependencySink, gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            batches.process(self.kind(), gov, |batch, gov| {
                let mut scratch = batch.rust_scratch(gov)?;
                let ext = self.0.extract_with_scratch(&batch.entry.rel_path, batch.bytes(), &mut scratch)?;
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
                let _resolution = admit_working_set(gov, RESOURCE, &[
                    (local_rows, RESOLVER_ROW_WIDTH), (ext.imports.len(), RESOLVER_ROW_WIDTH),
                    (4, key_bytes), (4, batch.bytes().len()),
                ])?;
                let mut output = ResolverOutputAdmission::new(gov)?;
                let mut resolved = resolve_file_with_admission(&ext, Some(&mut output))?;
                sink.update_file(&resolved.summary, gov).map_err(compact_error)?;
                resolved.edges.sort_unstable();
                resolved.edges.dedup();
                for edge in &resolved.edges {
                    sink.emit_edge(edge, gov).map_err(compact_error)?;
                }
                for unresolved in &resolved.unresolved {
                    sink.emit_unresolved(unresolved, gov).map_err(compact_error)?;
                }
                self.0.reset();
                Ok(())
            })
        }
    }
}

pub(crate) use compact_driver::SwiftPartitionDriver;
