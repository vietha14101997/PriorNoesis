//! Bounded Phase 2B.4: Bash Graph IR builder, direct one-hop source resolution,
//! execution-order command binding, incremental invalidation, and BASHIRV v1 rkyv cache codec.

use crate::compact_ir::PartitionEdge;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use tree_sitter::Parser;

use crate::export_index::SummaryLookup;
use crate::partition_driver::{DependencyKeyRows, DependencyKeySet, ResolverVec};
use crate::resource::{ResourceBudgetError, ResourceGovernor};
use crate::bash_lang::{
    bash_has_non_subshell_dynamic_exec, bash_has_source_or_dot_shadow,
    extract_bash_file_from_tree, is_bash_builtin, new_bash_parser, normalize_bash_rel_path,
    parse_bash_tree, recompute_bash_provider_complete, recompute_bash_provider_fp,
    recompute_bash_resolution_fp, BashCallKind, BashCallSite, BashFileExtraction, BashParseStatus,
    BashSourceKind, BashSourceSite, BashSymbol, BashUnrepresentableFunc,
};
#[cfg(any(test, feature = "compact-test-support"))]
use crate::ir::GraphIr;
use crate::ir::{
    verify_p1_ir_01_postcondition, EdgeProvenanceKind, FileInvalidationRecord,
    FileIrSummary, IncrementalUpdateReport, InvalidationReason,
    IrIdentityStability, IrInvariantError, IrResolutionCompleteness, NodeIdentityKind,
    ReverseDependencyIndex, UnresolvedRefKind, UnresolvedRefReason, UnresolvedReference,
};
use crate::ir_cache::{
    ExportedPartitionFile, HydratedPartitionFile, IrCacheError,
};
#[cfg(any(test, feature = "compact-test-support"))]
use crate::ir_cache::decode_rkyv;
use crate::scanner::is_bash_source_admitted;
use crate::{Confidence, FileCapability, RelationKind};

const BASH_IR_CACHE_MAGIC: &[u8; 8] = b"BASHIRV\0";
const BASH_IR_CACHE_FORMAT_VER: u32 = 1;
const BASH_IR_CACHE_HEADER_LEN: usize = 12;

fn bash_module_canonical_key(rel_path: &str, _module_name: &str) -> String {
    format!("{rel_path}::<module>#module")
}

struct ProviderCandidate<'a> {
    file: &'a str,
    symbol: &'a BashSymbol,
    established_end_byte: usize,
}

fn compare_bash_targets(left: &BashSymbol, right: &BashSymbol) -> std::cmp::Ordering {
    left.key.canonical_parts().into_iter().flat_map(str::bytes)
        .cmp(right.key.canonical_parts().into_iter().flat_map(str::bytes))
}

struct BashQueryRows<T> {
    rows: Vec<T>,
    _admission: Option<crate::resource::AdmissionGuard>,
}

impl<T> BashQueryRows<T> {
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
        Ok(Self { rows: Vec::new(), _admission: None })
    }
}

fn bash_query_copy(
    parts: &[&str], governor: Option<&ResourceGovernor>, resource: &'static str,
) -> Result<(String, Option<crate::resource::AdmissionGuard>), ResourceBudgetError> {
    let len = parts.iter().try_fold(0, |len, part| crate::partition_driver::add_work(len, part.len(), resource))?;
    let BashQueryRows { mut rows, _admission } = BashQueryRows::<u8>::new(governor, len, resource)?;
    for part in parts {
        rows.extend_from_slice(part.as_bytes());
    }
    Ok((String::from_utf8(rows).expect("copied UTF-8 Bash key"), _admission))
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct PerFileResolution<E = Vec<PartitionEdge>, U = Vec<UnresolvedReference>, D = BTreeSet<String>> {
    nodes: BTreeMap<String, BashNodeDto>,
    edges: E,
    unresolved: U,
    file_summary: Option<FileIrSummary>,
    deps: D,
    waiters: D,
}

#[derive(Debug, Clone)]
#[cfg(any(test, feature = "compact-test-support"))]
pub struct BashGraphBuilder {
    raw_sources: BTreeMap<String, Vec<u8>>,
    extractions: BTreeMap<String, BashFileExtraction>,
    per_file: BTreeMap<String, PerFileResolution>,
    graph: GraphIr,
    rdeps: ReverseDependencyIndex,
}

fn file_taints_caller_source_env(ext: &BashFileExtraction) -> bool {
    !ext.provider_complete
        || bash_has_source_or_dot_shadow(ext)
        || ext.has_dirname_shadow
        || ext.first_cd_byte.is_some()
        || ext.has_alias_or_expand_aliases
        || ext.has_eval
        || bash_has_non_subshell_dynamic_exec(ext)
}

fn local_blocks_source_admission(ext: &BashFileExtraction) -> bool {
    bash_has_source_or_dot_shadow(ext)
        || ext.has_dirname_shadow
        || ext.has_alias_or_expand_aliases
        || ext.has_eval
        || bash_has_non_subshell_dynamic_exec(ext)
}

#[cfg(any(test, feature = "compact-test-support"))]
impl BashGraphBuilder {
    pub fn build_from_sources(sources: &BTreeMap<String, Vec<u8>>) -> Self {
        let mut raw_sources = BTreeMap::new();
        let mut extractions = BTreeMap::new();
        let mut parser = new_bash_parser();
        for (raw_rel, bytes) in sources {
            let rel = normalize_bash_rel_path(raw_rel);
            if !is_bash_source_admitted(&rel, bytes) {
                continue;
            }
            let ext = parse_bash_file_with_parser(parser.as_mut(), &rel, bytes);
            raw_sources.insert(rel.clone(), bytes.clone());
            extractions.insert(rel, ext);
        }
        let mut builder = Self {
            raw_sources,
            extractions,
            per_file: BTreeMap::new(),
            graph: GraphIr::default(),
            rdeps: ReverseDependencyIndex::default(),
        };
        let all_files: BTreeSet<String> = builder.extractions.keys().cloned().collect();
        builder.resolve_files(&all_files);
        builder.rebuild_graph_ir();
        builder
    }

    pub fn graph(&self) -> &GraphIr {
        &self.graph
    }

    pub fn into_graph(self) -> GraphIr {
        self.graph
    }

    pub fn apply_changes(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        self.apply_changes_with_staged_check(updated_sources, removed_sources, |_, _| Ok(()))
    }

    pub(crate) fn apply_changes_with_staged_check<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        check_fn: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        let mut staged = self.clone();
        let old_cycle_files = self.compute_source_cycle_files();

        let mut reparsed_files = BTreeSet::new();
        let mut reresolved_files = BTreeSet::new();
        let mut removed_files = BTreeSet::new();
        let mut approx_changed = BTreeSet::new();
        let mut invalidation_map: BTreeMap<String, BTreeSet<InvalidationReason>> = BTreeMap::new();
        let mut provider_changed_or_removed = BTreeSet::new();
        let mut path_events = BTreeSet::new();
        let mut parse_call_count: u64 = 0;
        let mut parser = new_bash_parser();

        for raw_rem in removed_sources {
            let rel = normalize_bash_rel_path(raw_rem);
            if let Some(old_ext) = staged.extractions.remove(&rel) {
                let old_res = staged.per_file.remove(&rel);
                staged.raw_sources.remove(&rel);
                if is_file_approx_or_tainted(&old_ext, old_res.as_ref().and_then(|row| row.file_summary.as_ref())) {
                    approx_changed.insert(rel.clone());
                }
                removed_files.insert(rel.clone());
                provider_changed_or_removed.insert(rel.clone());
                path_events.insert(rel.clone());
                invalidation_map
                    .entry(rel)
                    .or_default()
                    .insert(InvalidationReason::FileDeleted);
            }
        }

        for (raw_upd, bytes) in updated_sources {
            let rel = normalize_bash_rel_path(raw_upd);
            let admitted = is_bash_source_admitted(&rel, bytes);
            if !admitted {
                // Bash -> Non-Bash shebang flip or invalid source: remove stale Bash entries cleanly
                if let Some(old_ext) = staged.extractions.remove(&rel) {
                    let old_res = staged.per_file.remove(&rel);
                    staged.raw_sources.remove(&rel);
                    if is_file_approx_or_tainted(&old_ext, old_res.as_ref().and_then(|row| row.file_summary.as_ref())) {
                        approx_changed.insert(rel.clone());
                    }
                    removed_files.insert(rel.clone());
                    provider_changed_or_removed.insert(rel.clone());
                    path_events.insert(rel.clone());
                    invalidation_map
                        .entry(rel)
                        .or_default()
                        .insert(InvalidationReason::FileDeleted);
                }
                continue;
            }
            let unchanged = staged
                .raw_sources
                .get(&rel)
                .is_some_and(|prev| prev == bytes)
                || staged
                    .extractions
                    .get(&rel)
                    .is_some_and(|e| e.body_fp == blake3::hash(bytes).to_hex().as_str());
            if unchanged {
                continue;
            }
            let old_was_approx = staged
                .extractions
                .get(&rel)
                .is_some_and(|e| is_file_approx_or_tainted(e, staged.per_file.get(&rel).and_then(|row| row.file_summary.as_ref())));
            let old_prov_fp = staged.extractions.get(&rel).map(|e| e.provider_fp.clone());
            parse_call_count += 1;
            let new_ext = parse_bash_file_with_parser(parser.as_mut(), &rel, bytes);
            let new_is_approx = is_file_approx_or_tainted(&new_ext, None);
            let new_prov_fp = new_ext.provider_fp.clone();
            let is_new = old_prov_fp.is_none();
            let prov_changed = old_prov_fp.as_deref() != Some(new_prov_fp.as_str());

            if old_was_approx || new_is_approx {
                approx_changed.insert(rel.clone());
            }

            staged.raw_sources.insert(rel.clone(), bytes.clone());
            staged.extractions.insert(rel.clone(), new_ext);
            reparsed_files.insert(rel.clone());
            reresolved_files.insert(rel.clone());
            if is_new || prov_changed {
                provider_changed_or_removed.insert(rel.clone());
                path_events.insert(rel.clone());
            }
            let reasons = invalidation_map.entry(rel).or_default();
            reasons.insert(if is_new {
                InvalidationReason::FileAdded
            } else {
                InvalidationReason::FileContentChanged
            });
            if prov_changed && !is_new {
                reasons.insert(InvalidationReason::ResolutionSurfaceChanged);
            }
        }

        // Seed reverse dependents of changed/removed providers & waiters on changed paths
        for prov in &provider_changed_or_removed {
            for dep in self.rdeps.direct_dependents(prov) {
                if staged.extractions.contains_key(&dep) && reresolved_files.insert(dep.clone()) {
                    invalidation_map
                        .entry(dep)
                        .or_default()
                        .insert(InvalidationReason::TransitiveReverseDependent);
                }
            }
        }
        for pe in &path_events {
            let wkey = format!("bash:path:{pe}");
            let wset = BTreeSet::from([wkey]);
            for wf in self.rdeps.waiters_for_modules(&wset) {
                if staged.extractions.contains_key(&wf) && reresolved_files.insert(wf.clone()) {
                    invalidation_map
                        .entry(wf)
                        .or_default()
                        .insert(InvalidationReason::MissingModuleAppeared);
                }
            }
        }

        staged.resolve_files(&reresolved_files);
        staged.rebuild_graph_ir();

        // Fixed-point loop over union(&self.rdeps, &staged.rdeps) after staged.rebuild_graph_ir()
        loop {
            let new_cycle_files = staged.compute_source_cycle_files();
            let mut next_wave = BTreeSet::new();

            for prov in &provider_changed_or_removed {
                for dep in self
                    .rdeps
                    .direct_dependents(prov)
                    .into_iter()
                    .chain(staged.rdeps.direct_dependents(prov))
                {
                    if staged.extractions.contains_key(&dep) && reresolved_files.insert(dep.clone())
                    {
                        invalidation_map
                            .entry(dep.clone())
                            .or_default()
                            .insert(InvalidationReason::TransitiveReverseDependent);
                        next_wave.insert(dep);
                    }
                }
            }

            let mut bfs_seeds: VecDeque<String> = old_cycle_files
                .symmetric_difference(&new_cycle_files)
                .cloned()
                .chain(approx_changed.iter().cloned())
                .collect();
            let mut visited_bfs = BTreeSet::new();
            while let Some(cf) = bfs_seeds.pop_front() {
                if !visited_bfs.insert(cf.clone()) {
                    continue;
                }
                if staged.extractions.contains_key(&cf) && reresolved_files.insert(cf.clone()) {
                    invalidation_map
                        .entry(cf.clone())
                        .or_default()
                        .insert(InvalidationReason::TransitiveReverseDependent);
                    next_wave.insert(cf.clone());
                }
                for dep in self
                    .rdeps
                    .direct_dependents(&cf)
                    .into_iter()
                    .chain(staged.rdeps.direct_dependents(&cf))
                {
                    if staged.extractions.contains_key(&dep) && reresolved_files.insert(dep.clone())
                    {
                        invalidation_map
                            .entry(dep.clone())
                            .or_default()
                            .insert(InvalidationReason::TransitiveReverseDependent);
                        next_wave.insert(dep.clone());
                    }
                    bfs_seeds.push_back(dep);
                }
            }

            if next_wave.is_empty() {
                break;
            }
            staged.resolve_files(&next_wave);
            staged.rebuild_graph_ir();
        }

        // Upgrade any surviving changed/added files whose resolution became approx after resolution
        let mut checked_approx = BTreeSet::new();
        loop {
            let candidates: Vec<String> = reresolved_files
                .iter()
                .filter(|f| !checked_approx.contains(*f))
                .cloned()
                .collect();
            if candidates.is_empty() {
                break;
            }
            let mut added_any = false;
            for f in candidates {
                checked_approx.insert(f.clone());
                if reparsed_files.contains(&f)
                    && staged
                        .per_file
                        .get(&f)
                        .and_then(|r| r.file_summary.as_ref())
                        .is_some_and(|s| {
                            s.resolution_completeness
                                == IrResolutionCompleteness::ConservativeApproximate
                        })
                    && approx_changed.insert(f.clone())
                {
                    let mut q = VecDeque::from([f.clone()]);
                    let mut seen = BTreeSet::new();
                    while let Some(cur) = q.pop_front() {
                        if !seen.insert(cur.clone()) {
                            continue;
                        }
                        for dep in self
                            .rdeps
                            .direct_dependents(&cur)
                            .into_iter()
                            .chain(staged.rdeps.direct_dependents(&cur))
                        {
                            if staged.extractions.contains_key(&dep) {
                                if reresolved_files.insert(dep.clone()) {
                                    invalidation_map
                                        .entry(dep.clone())
                                        .or_default()
                                        .insert(InvalidationReason::TransitiveReverseDependent);
                                    added_any = true;
                                }
                                q.push_back(dep);
                            }
                        }
                    }
                }
            }
            if added_any {
                staged.resolve_files(&reresolved_files);
                staged.rebuild_graph_ir();
            }
        }

        staged.graph.validate_invariants()?;

        let surviving_files: BTreeSet<String> = staged.extractions.keys().cloned().collect();
        let unchanged_reused_files: BTreeSet<String> = surviving_files
            .difference(&reresolved_files)
            .cloned()
            .collect();
        let parse_reused_file_count = surviving_files.difference(&reparsed_files).count() as u64;
        let fully_reused_file_count = unchanged_reused_files.len() as u64;

        let invalidations = invalidation_map
            .into_iter()
            .map(|(file, reasons)| FileInvalidationRecord { file, reasons })
            .collect();
        let parsed_file_count = reparsed_files.len() as u64;
        let resolved_file_count = reresolved_files.len() as u64;
        let conservative_fallback_triggered = !approx_changed.is_empty();
        let report = IncrementalUpdateReport {
            reparsed_files,
            reresolved_files,
            removed_files,
            unchanged_reused_files,
            invalidations,
            conservative_fallback_triggered,
            parsed_file_count,
            parse_reused_file_count,
            resolved_file_count,
            fully_reused_file_count,
            parser_init_count: if parse_call_count > 0 { 1 } else { 0 },
            parse_call_count,
            partition_resolve_fallbacks: 0,
            partition_parse_fallbacks: 0,
        };
        verify_p1_ir_01_postcondition(
            &self.rdeps,
            &staged.rdeps,
            &approx_changed,
            &surviving_files,
            &report,
        )?;
        check_fn(&staged.graph, &report)?;
        *self = staged;
        Ok(report)
    }

    fn resolve_files(&mut self, target_files: &BTreeSet<String>) {
        if target_files.is_empty() {
            return;
        }
        let cycle_files = self.compute_source_cycle_files();
        for f in target_files {
            if let Some(ext) = self.extractions.get(f) {
                let res = resolve_single_bash_file(ext, &self.extractions, &cycle_files);
                self.per_file.insert(f.clone(), res);
            }
        }
    }

    fn compute_source_cycle_files(&self) -> BTreeSet<String> {
        compute_bash_cycles(&self.extractions, BashProvider::from_extraction)
    }

    fn rebuild_graph_ir(&mut self) {
        let mut graph = GraphIr::default();
        let mut rdeps = ReverseDependencyIndex::default();

        for (file, res) in &self.per_file {
            for (k, node) in &res.nodes {
                graph.nodes.insert(k.clone(), std::sync::Arc::new(node.compact_fields().to_legacy_node(&node.file_path)));
            }
            for e in &res.edges {
                graph.edges.insert(std::sync::Arc::new(e.to_legacy_edge()));
            }
            for u in &res.unresolved {
                graph.unresolved_references.insert(std::sync::Arc::new(u.clone()));
            }
            if let Some(summary) = &res.file_summary {
                graph.files.insert(file.clone(), summary.clone());
            }
            if !res.deps.is_empty() {
                rdeps.forward_deps.insert(file.clone(), res.deps.clone());
            }
            for w in &res.waiters {
                rdeps
                    .unresolved_module_waiters
                    .entry(w.clone())
                    .or_default()
                    .insert(file.clone());
            }
        }
        rdeps.rebuild_from_forward();
        graph.dependencies = rdeps.clone();
        self.graph = graph;
        self.rdeps = rdeps;
    }

    pub(crate) fn export_cache_entries(&self) -> Result<Vec<ExportedPartitionFile>, IrCacheError> {
        let mut out = Vec::with_capacity(self.extractions.len());
        for (rel, ext) in &self.extractions {
            let res = self.per_file.get(rel).ok_or_else(|| {
                IrCacheError::Integrity(format!("missing resolved data for '{rel}'"))
            })?;
            out.push(encode_cache_row(rel, ext, res)?);
        }
        Ok(out)
    }

    pub(crate) fn from_hydrated_entries(
        entries: &[&HydratedPartitionFile],
        max_blob_bytes: usize,
        max_total_bytes: usize,
        decoded_acc: &mut usize,
    ) -> Result<Self, IrCacheError> {
        let raw_sources = BTreeMap::new();
        let mut extractions = BTreeMap::new();
        let mut per_file = BTreeMap::new();

        for entry in entries {
            let (ext, res) = decode_verified_cache_file(
                entry, max_blob_bytes, max_total_bytes, decoded_acc,
            )?;
            extractions.insert(entry.rel_path.clone(), ext);
            per_file.insert(entry.rel_path.clone(), res);
        }

        let mut builder = Self {
            raw_sources,
            extractions,
            per_file,
            graph: GraphIr::default(),
            rdeps: ReverseDependencyIndex::default(),
        };
        builder.rebuild_graph_ir();
        builder.graph.validate_invariants()?;
        Ok(builder)
    }
}
#[cfg(any(test, feature = "compact-test-support"))]

fn decode_verified_cache_file(
    entry: &HydratedPartitionFile,
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
) -> Result<(BashFileExtraction, PerFileResolution), IrCacheError> {
    decode_verified_bash_payloads(
        entry,
        &entry.parsed_payload,
        &entry.resolved_payload,
        max_blob_bytes,
        max_total_bytes,
        decoded_acc,
    )
}

fn decode_verified_bash_file_admitted(
    entry: &HydratedPartitionFile,
    limits: priornoesis_storage::IrCacheLimits,
    decoded_acc: &mut usize,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<((BashFileExtraction, PerFileResolution), crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    check_bash_partition(entry)?;
    let parsed_bytes = entry.parsed_payload_admitted(limits, gov)?;
    let (ext, mut guard) = decode_bash_parsed_admitted(
        &parsed_bytes, limits.max_blob_bytes, limits.max_total_hydrated_bytes, decoded_acc, gov, false,
    )?;
    drop(parsed_bytes);
    let resolved_bytes = entry.resolved_payload_admitted(limits, gov)?;
    let (res, resolved_guard) = decode_bash_resolved_admitted(
        &resolved_bytes, limits.max_blob_bytes, limits.max_total_hydrated_bytes, decoded_acc, gov,
    )?;
    drop(resolved_bytes);
    guard.absorb(resolved_guard);
    let _validation = crate::ir_cache::admit_cache_working_set(
        gov, "bash-cached-validation", &[(1, bash_validation_bytes(&ext)?)],
    )?;
    validate_bash_decoded(entry, &ext, &res)?;
    Ok(((ext, res), guard))
}

/// Temporaries of `validate_bash_decoded`: one canonical key spelling at a
/// time while fingerprinting, and the four fingerprint hex strings.
fn bash_validation_bytes(ext: &BashFileExtraction) -> Result<usize, crate::ir_cache::CompactCacheLoadError> {
    let mut longest = 0usize;
    for symbol in &ext.symbols {
        let len = symbol.key.canonical_parts().iter().try_fold(0usize, |n, part| {
            crate::partition_driver::add_work(n, part.len(), "bash-cached-validation")
        })?;
        longest = longest.max(len);
    }
    Ok(crate::partition_driver::add_work(longest, 4 * 64, "bash-cached-validation")?)
}

fn check_bash_partition(entry: &HydratedPartitionFile) -> Result<(), IrCacheError> {
    if entry.partition != "bash" {
        return Err(IrCacheError::IncompatiblePartition(format!(
            "hydrated Bash entry '{}' has partition '{}'",
            entry.rel_path, entry.partition
        )));
    }
    Ok(())
}
#[cfg(any(test, feature = "compact-test-support"))]

fn decode_verified_bash_payloads(
    entry: &HydratedPartitionFile,
    parsed_payload: &[u8],
    resolved_payload: &[u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
) -> Result<(BashFileExtraction, PerFileResolution), IrCacheError> {
    check_bash_partition(entry)?;
    let ext = decode_bash_parsed_v1(
        parsed_payload,
        max_blob_bytes,
        max_total_bytes,
        decoded_acc,
    )?;
    let res = decode_bash_resolved_v1(
        resolved_payload,
        max_blob_bytes,
        max_total_bytes,
        decoded_acc,
    )?;
    validate_bash_decoded(entry, &ext, &res)?;
    Ok((ext, res))
}

/// Admission, metadata, summary and ownership checks of a decoded row.
fn validate_bash_decoded(
    entry: &HydratedPartitionFile,
    ext: &BashFileExtraction,
    res: &PerFileResolution,
) -> Result<(), IrCacheError> {
    let expected_pc = recompute_bash_provider_complete(&ext);
    let expected_pfp = recompute_bash_provider_fp(&ext);
    let expected_rfp = recompute_bash_resolution_fp(&ext);
    if ext.provider_complete != expected_pc
        || ext.provider_fp != expected_pfp
        || ext.resolution_fp != expected_rfp
        || entry.file_resolution_fp != expected_pfp
        || entry.resolution_fp != expected_rfp
    {
        return Err(IrCacheError::IncompatiblePartition(format!(
            "stale or mismatched Bash cache metadata for '{}'",
            entry.rel_path
        )));
    }
    if !ext.is_admitted || !crate::scanner::is_bash_candidate_path(&entry.rel_path) {
        return Err(IrCacheError::Integrity(format!(
            "hydrated Bash entry '{}' does not satisfy source admission",
            entry.rel_path
        )));
    }
    if ext.rel_path != entry.rel_path
        || ext.body_fp != entry.body_fp
        || ext.body_fp != entry.content_blake3
        || ext.parse_status.as_str() != entry.parse_status
        || ext.parse_error_count != entry.parse_error_count
        || res.deps != entry.expected_file_deps
        || res.waiters != entry.expected_waiter_keys
    {
        return Err(IrCacheError::Integrity(format!(
            "hydrated Bash metadata mismatch for '{}'",
            entry.rel_path
        )));
    }
    let Some(ref sum) = res.file_summary else {
        return Err(IrCacheError::Integrity(format!(
            "hydrated Bash missing FileIrSummary for '{}'",
            entry.rel_path
        )));
    };
    if sum.rel_path != entry.rel_path
        || sum.module_name != ext.module_name
        || sum.content_blake3 != entry.content_blake3
        || sum.body_fp != entry.body_fp
        || sum.resolution_fp != expected_rfp
        || crate::ir_cache::completeness_str(sum.resolution_completeness)
            != entry.resolution_completeness
        || sum.capability.parse_status != ext.parse_status.as_str()
        || sum.parse_error_count != ext.parse_error_count
        || sum.capability.unresolved_references as usize != res.unresolved.len()
    {
        return Err(IrCacheError::Integrity(format!(
            "hydrated Bash summary mismatch for '{}'",
            entry.rel_path
        )));
    }
    let owned = |key: &str| key.strip_prefix(entry.rel_path.as_str()).is_some_and(|rest| rest.starts_with("::"));
    for (nk, n) in &res.nodes {
        if n.file_path != entry.rel_path
            || !owned(&n.canonical_key)
            || n.canonical_key != *nk
        {
            return Err(IrCacheError::Integrity(format!(
                "hydrated Bash node ownership mismatch for '{}': '{}'",
                entry.rel_path, n.canonical_key
            )));
        }
    }
    for e in &res.edges {
        if e.site_file != entry.rel_path || !owned(&e.src)
        {
            return Err(IrCacheError::Integrity(format!(
                "hydrated Bash edge ownership mismatch for '{}': '{}' -> '{}'",
                entry.rel_path, e.src, e.dst
            )));
        }
    }
    for u in &res.unresolved {
        if u.file != entry.rel_path {
            return Err(IrCacheError::Integrity(format!(
                "hydrated Bash unresolved ownership mismatch for '{}': '{}'",
                entry.rel_path, u.file
            )));
        }
    }
    Ok(())
}

fn is_file_approx_or_tainted(ext: &BashFileExtraction, summary: Option<&FileIrSummary>) -> bool {
    !ext.provider_complete
        || ext.parse_error_count > 0
        || file_taints_caller_source_env(ext)
        || summary
            .is_some_and(|s| {
                s.resolution_completeness == IrResolutionCompleteness::ConservativeApproximate
            })
}

fn parse_bash_file_with_parser(
    parser_opt: Option<&mut Parser>,
    rel_path: &str,
    source_bytes: &[u8],
) -> BashFileExtraction {
    let tree = parse_bash_tree(parser_opt, source_bytes);
    extract_bash_file_from_tree(rel_path, source_bytes, tree.as_ref())
}

struct BashProvider<'a> {
    module_name: &'a str,
    symbols: &'a [BashSymbol],
    unset_names: &'a BTreeSet<String>,
    source_sites: &'a [BashSourceSite],
    provider_complete: bool,
    blocks_sources: bool,
    taints_caller: bool,
}

impl<'a> BashProvider<'a> {
    fn from_extraction(ext: &'a BashFileExtraction) -> Self {
        Self {
            module_name: &ext.module_name,
            symbols: &ext.symbols,
            unset_names: &ext.unset_names,
            source_sites: &ext.source_sites,
            provider_complete: ext.provider_complete,
            blocks_sources: local_blocks_source_admission(ext),
            taints_caller: file_taints_caller_source_env(ext),
        }
    }
}

trait BashCycleMembership {
    fn contains_path(&self, path: &str) -> bool;
}

impl BashCycleMembership for BTreeSet<String> {
    fn contains_path(&self, path: &str) -> bool {
        self.contains(path)
    }
}

struct BashCycleRows<'a> {
    paths: BashQueryRows<&'a str>,
    flags: BashQueryRows<bool>,
}

impl BashCycleMembership for BashCycleRows<'_> {
    fn contains_path(&self, path: &str) -> bool {
        self.paths.rows.binary_search(&path).ok().is_some_and(|index| self.flags.rows[index])
    }
}

fn compute_bash_cycles<'a, T: 'a>(
    files: &'a impl SummaryLookup<T>,
    provider: impl Fn(&'a T) -> BashProvider<'a>,
) -> BTreeSet<String> {
    let cycles = compute_bash_cycle_rows(files, provider, None).expect("unmetered Bash source traversal");
    cycles.paths.rows.iter().zip(&cycles.flags.rows)
        .filter_map(|(&path, &cycles)| cycles.then(|| path.to_owned()))
        .collect()
}

fn compute_bash_cycle_rows<'a, T: 'a>(
    files: &'a impl SummaryLookup<T>,
    provider: impl Fn(&'a T) -> BashProvider<'a>,
    governor: Option<&ResourceGovernor>,
) -> Result<BashCycleRows<'a>, ResourceBudgetError> {
    let governor = governor.filter(|owner| owner.uses_exact_vec_layouts());
    let count = files.iter_items().count();
    let mut paths = BashQueryRows::new(governor, count, "bash-cycle-paths")?;
    paths.rows.extend(files.iter_items().map(|(path, _)| path.as_str()));
    paths.rows.sort_unstable();
    let mut adjacency = BashQueryRows::new(governor, count, "bash-cycle-adjacency")?;
    let mut flags = BashQueryRows::new(governor, count, "bash-cycle-membership")?;
    flags.rows.resize(count, false);
    for path in &paths.rows {
        let ext = provider(files.get(path).expect("Bash cycle path came from the inventory"));
        let capacity = if ext.blocks_sources { 0 } else { ext.source_sites.len() };
        let mut neighbors = BashQueryRows::new(governor, capacity, "bash-cycle-neighbors")?;
        for site in ext.source_sites.iter().take(capacity) {
            match &site.kind {
                BashSourceKind::StaticScriptRelative { resolved_rel_path } => {
                    let Ok(target) = paths.rows.binary_search(&resolved_rel_path.as_str()) else {
                        break;
                    };
                    neighbors.rows.push(target);
                    if files.get(resolved_rel_path).is_some_and(|target| provider(target).taints_caller) {
                        break;
                    }
                }
                BashSourceKind::Unsupported { .. } => break,
            }
        }
        neighbors.rows.sort_unstable();
        neighbors.rows.dedup();
        adjacency.rows.push(neighbors);
    }
    let mut visited = BashQueryRows::new(governor, count, "bash-cycle-visited")?;
    visited.rows.resize(count, false);
    let mut queue = BashQueryRows::new(governor, count, "bash-cycle-frontier")?;
    for start in 0..count {
        visited.rows.fill(false);
        queue.rows.clear();
        queue.rows.push(start);
        visited.rows[start] = true;
        let mut next = 0;
        'search: while let Some(&current) = queue.rows.get(next) {
            for &target in &adjacency.rows[current].rows {
                if target == start {
                    flags.rows[start] = true;
                    break 'search;
                }
                if !visited.rows[target] {
                    queue.rows.push(target);
                    visited.rows[target] = true;
                }
            }
            next += 1;
        }
    }
    Ok(BashCycleRows { paths, flags })
}

fn bash_declaration_nodes(ext: &BashFileExtraction) -> BTreeMap<String, BashNodeDto> {
    bash_declaration_rows(ext).map(|node| (node.canonical_key.clone(), node)).collect()
}

fn bash_node_fields<'a>(
    ext: &'a BashFileExtraction,
    key: &'a str,
    symbol: Option<&'a crate::bash_lang::BashSymbol>,
    fingerprint: Option<&'a str>,
) -> crate::compact_ir::CompactNodeFields<'a> {
    use crate::compact_ir::CompactNodeFields;
    if let Some(symbol) = symbol {
        CompactNodeFields {
            canonical_key: key,
            module_name: &ext.module_name,
            container: None,
            name: &symbol.name,
            qualified_name: &symbol.qualified_name,
            kind: &symbol.kind,
            start_line: symbol.start_line,
            end_line: symbol.end_line,
            identity_kind: NodeIdentityKind::Symbol,
            identity_stability: symbol.identity_stability,
            has_parse_error: symbol.has_parse_error,
            ast_v2_fp: fingerprint,
            resolution_fp: &ext.resolution_fp,
            docstring: None,
        }
    } else {
        CompactNodeFields {
            canonical_key: key,
            module_name: &ext.module_name,
            container: None,
            name: "<module>",
            qualified_name: &ext.module_name,
            kind: "module",
            start_line: 1,
            end_line: 1,
            identity_kind: NodeIdentityKind::Module,
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: ext.parse_error_count > 0,
            ast_v2_fp: None,
            resolution_fp: &ext.resolution_fp,
            docstring: None,
        }
    }
}

fn bash_declaration_rows<'a>(ext: &'a BashFileExtraction) -> impl Iterator<Item = BashNodeDto> + 'a {
    let path = &ext.rel_path;
    std::iter::once(None)
        .chain(ext.symbols.iter().map(Some))
        .map(move |symbol| {
            let key = symbol.map(|symbol| symbol.key.to_canonical_string())
                .unwrap_or_else(|| format!("{path}::<module>#module"));
            let fingerprint = symbol.and_then(|symbol| symbol.fingerprint.as_ref())
                .map(|value| value.as_storage_string());
            let fields = bash_node_fields(ext, &key, symbol, fingerprint.as_deref());
            BashNodeDto {
                file_path: path.to_owned(),
                module_name: fields.module_name.to_owned(),
                name: fields.name.to_owned(),
                qualified_name: fields.qualified_name.to_owned(),
                kind: fields.kind.to_owned(),
                start_line: fields.start_line,
                end_line: fields.end_line,
                is_module: fields.identity_kind == NodeIdentityKind::Module,
                is_durable: fields.identity_stability == IrIdentityStability::DurableCanonical,
                has_parse_error: fields.has_parse_error,
                resolution_fp: fields.resolution_fp.to_owned(),
                ast_v2_fp: fingerprint,
                canonical_key: key,
            }
        })
}

fn resolve_single_bash_file(
    ext: &BashFileExtraction,
    all_exts: &BTreeMap<String, BashFileExtraction>,
    cycle_files: &BTreeSet<String>,
) -> PerFileResolution {
    let resolved = resolve_bash_file(ext, |path| all_exts.get(path).map(BashProvider::from_extraction), cycle_files, None)
        .expect("unmetered Bash resolution");
    PerFileResolution {
        nodes: resolved.nodes,
        edges: resolved.edges.into_unmetered_rows(),
        unresolved: resolved.unresolved.into_unmetered_rows(),
        file_summary: resolved.file_summary,
        deps: resolved.deps.into_unmetered_keys(),
        waiters: resolved.waiters.into_unmetered_keys(),
    }
}

type CompactBashResolution = PerFileResolution<ResolverVec<PartitionEdge>, ResolverVec<UnresolvedReference>, DependencyKeySet>;

fn resolve_bash_file<'a>(
    ext: &'a BashFileExtraction,
    provider: impl Fn(&str) -> Option<BashProvider<'a>>,
    cycle_files: &impl BashCycleMembership,
    mut governor: Option<&mut ResourceGovernor>,
) -> Result<CompactBashResolution, ResourceBudgetError> {
    let query_governor = governor.as_deref().filter(|owner| owner.uses_exact_vec_layouts()).cloned();
    let query_governor = query_governor.as_ref();
    let mut res = PerFileResolution {
        nodes: if governor.is_none() { bash_declaration_nodes(ext) } else { BTreeMap::new() },
        edges: ResolverVec::new(governor.as_deref_mut(), "resolver-edges")?,
        unresolved: ResolverVec::new(governor.as_deref_mut(), "resolver-unresolved")?,
        file_summary: None,
        deps: DependencyKeySet::new(governor.as_deref_mut(), "resolver-dependency-files")?,
        waiters: DependencyKeySet::new(governor, "resolver-dependency-waiters")?,
    };
    let rel_path = &ext.rel_path;
    let mod_key = bash_module_canonical_key(rel_path, &ext.module_name);

    for uf in &ext.unrepresentable_funcs {

        res.unresolved.try_push(UnresolvedReference {
            file: rel_path.clone(),
            enclosing_symbol: None,
            line: uf.line,
            kind: UnresolvedRefKind::Reference,
            raw_target: uf.raw_name.clone(),
            reason: UnresolvedRefReason::UnrepresentableSymbolName,
        })?;
    }

    // Track earliest tainted byte offset from incomplete/missing/unsupported source sites
    let mut tainted_after_byte: Option<usize> = None;
    let mut note_taint_at = |b: usize| {
        tainted_after_byte = Some(tainted_after_byte.map_or(b, |cur| cur.min(b)));
    };
    if let Some(eb) = ext.first_eval_byte {
        note_taint_at(eb);
    }

    let mut direct_providers = BashQueryRows::<(&str, usize)>::new(
        query_governor, ext.source_sites.len(), "bash-resolver-source-providers",
    )?;
    let in_cycle = cycle_files.contains_path(rel_path);
    let mut prior_provider_tainted_source_env = false;

    for ss in &ext.source_sites {

        match &ss.kind {
            BashSourceKind::StaticScriptRelative { resolved_rel_path } => {
                if local_blocks_source_admission(ext) || prior_provider_tainted_source_env {
                    res.unresolved.try_push(UnresolvedReference {
                        file: rel_path.clone(),
                        enclosing_symbol: None,
                        line: ss.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: ss.raw_target.clone(),
                        reason: UnresolvedRefReason::DynamicImportOrRequire,
                    })?;
                    note_taint_at(ss.start_byte);
                    continue;
                }
                if resolved_rel_path == rel_path
                    || (in_cycle && cycle_files.contains_path(resolved_rel_path))
                {
                    res.unresolved.try_push(UnresolvedReference {
                        file: rel_path.clone(),
                        enclosing_symbol: None,
                        line: ss.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: ss.raw_target.clone(),
                        reason: UnresolvedRefReason::ReExportCycle,
                    })?;
                    if *resolved_rel_path != *rel_path {
                        res.deps.record(&[resolved_rel_path])?;
                    }
                    note_taint_at(ss.start_byte);
                    prior_provider_tainted_source_env = true;
                    continue;
                }
                if let Some(target_ext) = provider(resolved_rel_path) {
                    if target_ext.taints_caller
                        || cycle_files.contains_path(resolved_rel_path)
                    {
                        prior_provider_tainted_source_env = true;
                    }
                    let target_mod_key =
                        bash_module_canonical_key(resolved_rel_path, target_ext.module_name);
                    res.edges.try_push(PartitionEdge::new(
                        mod_key.clone(),
                        target_mod_key,
                        RelationKind::ImportsFrom,
                        EdgeProvenanceKind::RelativeImportModule,
                        rel_path.clone(),
                        ss.line,
                        vec![ss.raw_target.clone()],
                    ))?;
                    if *resolved_rel_path != *rel_path {
                        res.deps.record(&[resolved_rel_path])?;
                    }
                    if target_ext.provider_complete
                        && !cycle_files.contains_path(resolved_rel_path)
                    {
                        match direct_providers.rows.binary_search_by_key(&resolved_rel_path.as_str(), |(file, _)| *file) {
                            Ok(index) => {
                                let first_end = &mut direct_providers.rows[index].1;
                                *first_end = (*first_end).min(ss.end_byte);
                            }
                            Err(index) => direct_providers.rows.insert(index, (resolved_rel_path.as_str(), ss.end_byte)),
                        }
                    } else {
                        note_taint_at(ss.start_byte);
                    }
                } else {
                    res.unresolved.try_push(UnresolvedReference {
                        file: rel_path.clone(),
                        enclosing_symbol: None,
                        line: ss.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: ss.raw_target.clone(),
                        reason: UnresolvedRefReason::ExternalOrMissingModule,
                    })?;
                    res.waiters.record(&["bash:path:", resolved_rel_path])?;
                    note_taint_at(ss.start_byte);
                    prior_provider_tainted_source_env = true;
                }
            }
            BashSourceKind::Unsupported {
                is_external_or_missing,
                ..
            } => {
                res.unresolved.try_push(UnresolvedReference {
                    file: rel_path.clone(),
                    enclosing_symbol: None,
                    line: ss.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: ss.raw_target.clone(),
                    reason: if *is_external_or_missing {
                        UnresolvedRefReason::ExternalOrMissingModule
                    } else {
                        UnresolvedRefReason::DynamicImportOrRequire
                    },
                })?;
                note_taint_at(ss.start_byte);
                prior_provider_tainted_source_env = true;
            }
        }
    }

    // Keep one borrowed declaration per eligible source row, including duplicates.
    let mut candidate_count = ext.symbols.len();
    for &(path, _) in &direct_providers.rows {
        if let Some(provided) = provider(path) {
            candidate_count = crate::partition_driver::add_work(
                candidate_count, provided.symbols.len(), "bash-resolver-candidate-index",
            )?;
        }
    }
    let mut candidates = BashQueryRows::new(query_governor, candidate_count, "bash-resolver-candidate-index")?;
    candidates.rows.extend(ext.symbols.iter().map(|symbol| ProviderCandidate {
        file: rel_path, symbol, established_end_byte: symbol.stmt_end_byte,
    }));
    for &(file, source_end) in &direct_providers.rows {
        if let Some(provided) = provider(file) {
            candidates.rows.extend(provided.symbols.iter().map(|symbol| ProviderCandidate {
                file, symbol, established_end_byte: source_end,
            }));
        }
    }
    candidates.rows.sort_unstable_by(|left, right| left.symbol.name.cmp(&right.symbol.name)
        .then_with(|| compare_bash_targets(left.symbol, right.symbol)));
    let is_poisoned = |name: &str| {
        ext.unset_names.contains(name) || direct_providers.rows.iter().any(|&(file, _)| {
            provider(file).is_some_and(|provided| provided.unset_names.contains(name))
        })
    };

    let file_globally_tainted = ext.has_eval
        || ext.has_alias_or_expand_aliases
        || ext.has_dynamic_unset
        || bash_has_non_subshell_dynamic_exec(ext)
        || ext.has_trap
        || ext.has_top_level_parse_error
        || in_cycle;

    let is_in_subshell_taint = |byte_pos: usize| -> bool {
        ext.subshell_taint_spans
            .iter()
            .any(|&(s, e)| byte_pos >= s && byte_pos < e)
    };

    let is_site_tainted = |byte_pos: usize, in_function: bool| -> bool {
        file_globally_tainted
            || is_in_subshell_taint(byte_pos)
            || if in_function {
                tainted_after_byte.is_some()
            } else {
                tainted_after_byte.is_some_and(|tb| byte_pos >= tb)
            }
    };

    for call in &ext.call_sites {

        let enc_sym = call
            .enclosing_symbol_idx
            .and_then(|idx| ext.symbols.get(idx))
            .map(|s| s.key.to_canonical_string());
        let src_key = enc_sym.clone().unwrap_or_else(|| mod_key.clone());

        if call.has_parse_error {
            res.unresolved.try_push(UnresolvedReference {
                file: rel_path.clone(),
                enclosing_symbol: enc_sym,
                line: call.line,
                kind: UnresolvedRefKind::Call,
                raw_target: call.raw_target.clone(),
                reason: UnresolvedRefReason::ParseErrorInSite,
            })?;
            continue;
        }

        match &call.kind {
            BashCallKind::Dynamic(_) => {
                res.unresolved.try_push(UnresolvedReference {
                    file: rel_path.clone(),
                    enclosing_symbol: enc_sym,
                    line: call.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: call.raw_target.clone(),
                    reason: UnresolvedRefReason::DynamicCallee,
                })?;
            }
            BashCallKind::PathQualified(_) => {
                res.unresolved.try_push(UnresolvedReference {
                    file: rel_path.clone(),
                    enclosing_symbol: enc_sym,
                    line: call.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: call.raw_target.clone(),
                    reason: UnresolvedRefReason::ExternalOrMissingModule,
                })?;
            }
            BashCallKind::WrapperDispatch {
                wrapper,
                inner_is_known_builtin,
                ..
            } => {
                if wrapper == "builtin" && *inner_is_known_builtin {
                    continue;
                }
                res.unresolved.try_push(UnresolvedReference {
                    file: rel_path.clone(),
                    enclosing_symbol: enc_sym,
                    line: call.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: call.raw_target.clone(),
                    reason: UnresolvedRefReason::ExternalOrMissingModule,
                })?;
            }
            BashCallKind::StaticWord(name) => {
                let start = candidates.rows.partition_point(|candidate| candidate.symbol.name.as_str() < name.as_str());
                let count = candidates.rows[start..].partition_point(|candidate| candidate.symbol.name == *name);
                let cand_list = &candidates.rows[start..start + count];
                if is_bash_builtin(name) {
                    if cand_list.is_empty() {
                        // Supported builtin invocation without shadowing function: skip cleanly
                        continue;
                    }
                    // Ambiguous builtin shadowing: fail closed as unresolved
                    res.unresolved.try_push(UnresolvedReference {
                        file: rel_path.clone(),
                        enclosing_symbol: enc_sym,
                        line: call.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: call.raw_target.clone(),
                        reason: UnresolvedRefReason::UnboundName,
                    })?;
                    continue;
                }

                if cand_list.is_empty() {
                    // External / unknown command (D-SH-4 Option U1)
                    res.unresolved.try_push(UnresolvedReference {
                        file: rel_path.clone(),
                        enclosing_symbol: enc_sym,
                        line: call.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: call.raw_target.clone(),
                        reason: UnresolvedRefReason::ExternalOrMissingModule,
                    })?;
                    continue;
                }

                if cand_list.len() > 1 {
                    let distinct = cand_list.chunk_by(|left, right| compare_bash_targets(left.symbol, right.symbol).is_eq());
                    let mut text_owner: Option<crate::resource::AdmissionGuard> = None;
                    let mut keys = BashQueryRows::new(query_governor, distinct.clone().count(), "bash-resolver-candidate-keys")?;
                    for group in distinct {
                        let (key, pending) = bash_query_copy(
                            &group[0].symbol.key.canonical_parts(), query_governor, "bash-resolver-candidate-text",
                        )?;
                        if let Some(pending) = pending {
                            if let Some(owner) = &mut text_owner {
                                owner.absorb(pending);
                            } else {
                                text_owner = Some(pending);
                            }
                        }
                        keys.rows.push(key);
                    }
                    res.unresolved.try_push(UnresolvedReference {
                        file: rel_path.clone(),
                        enclosing_symbol: enc_sym,
                        line: call.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: call.raw_target.clone(),
                        reason: UnresolvedRefReason::AmbiguousTarget { candidates: keys.rows },
                    })?;
                    continue;
                }

                let target = &cand_list[0];
                if !target.symbol.eligible_callable_target
                    || is_poisoned(name)
                    || is_site_tainted(call.byte_offset, call.enclosing_symbol_idx.is_some())
                {
                    res.unresolved.try_push(UnresolvedReference {
                        file: rel_path.clone(),
                        enclosing_symbol: enc_sym,
                        line: call.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: call.raw_target.clone(),
                        reason: UnresolvedRefReason::UnboundName,
                    })?;
                    continue;
                }

                // Execution-order proof (SH-C07):
                let order_ok = if let Some(caller_idx) = call.enclosing_symbol_idx {
                    let caller_fn = &ext.symbols[caller_idx];
                    if is_site_tainted(caller_fn.decl_start_byte, false) {
                        false
                    } else if compare_bash_targets(target.symbol, caller_fn).is_eq() {
                        true // direct self-recursion inside untainted function
                    } else {
                        target.established_end_byte < caller_fn.decl_start_byte
                    }
                } else {
                    target.established_end_byte < call.byte_offset
                };

                if !order_ok {
                    res.unresolved.try_push(UnresolvedReference {
                        file: rel_path.clone(),
                        enclosing_symbol: enc_sym,
                        line: call.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: call.raw_target.clone(),
                        reason: UnresolvedRefReason::UnboundName,
                    })?;
                    continue;
                }

                let prov_kind = if target.file == rel_path.as_str() {
                    EdgeProvenanceKind::LexicalDirectCall
                } else {
                    EdgeProvenanceKind::ImportedDirectCall
                };
                let (target_key, _target_owner) = bash_query_copy(
                    &target.symbol.key.canonical_parts(), query_governor, "bash-resolver-candidate-text",
                )?;
                res.edges.try_push(PartitionEdge::new(
                    src_key,
                    target_key,
                    RelationKind::Calls,
                    prov_kind,
                    rel_path.clone(),
                    call.line,
                    vec![name.clone()],
                ))?;
            }
        }
    }

    res.unresolved.sort_and_dedup();
    let completeness = if ext.parse_error_count == 0
        && !file_globally_tainted
        && tainted_after_byte.is_none()
        && res.unresolved.is_empty()
    {
        IrResolutionCompleteness::Complete
    } else {
        IrResolutionCompleteness::ConservativeApproximate
    };

    res.file_summary = Some(FileIrSummary {
        rel_path: rel_path.clone(),
        module_name: ext.module_name.clone(),
        content_blake3: ext.body_fp.clone(),
        body_fp: ext.body_fp.clone(),
        resolution_fp: ext.resolution_fp.clone(),
        resolution_completeness: completeness,
        has_wildcard_import: false,
        parse_error_count: ext.parse_error_count,
        capability: FileCapability {
            language: "bash".to_string(),
            analysis_tier: 1,
            parse_status: ext.parse_status.as_str().to_string(),
            symbol_resolution: "ast_v2_local".to_string(),
            call_graph: "bash_ast_v2_cross_file".to_string(),
            unresolved_references: res.unresolved.len() as u32,
        },
    });

    Ok(res)
}

// ============================================================================
// BASHIRV v1 lossless rkyv DTOs
// ============================================================================

#[derive(Archive, RkyvSerialize, RkyvDeserialize)]
pub struct BashSymbolDto {
    pub canonical_key: String,
    pub name: String,
    pub qualified_name: String,
    pub kind: String,
    pub start_line: u32,
    pub end_line: u32,
    pub header_start_byte: usize,
    pub decl_start_byte: usize,
    pub decl_end_byte: usize,
    pub stmt_end_byte: usize,
    pub name_start_byte: usize,
    pub name_end_byte: usize,
    pub is_durable: bool,
    pub has_parse_error: bool,
    pub fingerprint_str: Option<String>,
    pub is_top_level_unconditional: bool,
    pub is_unique_in_file: bool,
    pub is_builtin_shadow: bool,
    pub body_is_supported_compound: bool,
    pub eligible_callable_target: bool,
}

#[derive(Archive, RkyvSerialize, RkyvDeserialize)]
pub struct BashFileExtractDto {
    pub rel_path: String,
    pub module_name: String,
    pub is_admitted: bool,
    pub parse_status: u8,
    pub parse_error_count: u32,
    pub symbols: Vec<BashSymbolDto>,
    pub unrepresentable_funcs: Vec<BashUnrepresentableFunc>,
    pub source_sites: Vec<BashSourceSite>,
    pub call_sites: Vec<BashCallSite>,
    pub first_cd_byte: Option<usize>,
    pub has_eval: bool,
    pub first_eval_byte: Option<usize>,
    pub has_alias_or_expand_aliases: bool,
    pub has_trap: bool,
    pub has_top_level_return_or_exit: bool,
    pub has_unknown_top_level_stmt: bool,
    pub has_any_source_cmd: bool,
    pub has_dynamic_unset: bool,
    pub has_any_subshell_unset: bool,
    pub unset_names: Vec<String>,
    pub subshell_taint_spans: Vec<(usize, usize)>,
    pub has_nested_or_conditional_or_dup_func: bool,
    pub has_dirname_shadow: bool,
    pub has_top_level_parse_error: bool,
    pub provider_complete: bool,
    pub body_fp: String,
    pub provider_fp: String,
    pub resolution_fp: String,
}

impl BashFileExtractDto {
    pub fn from_extraction(ext: &BashFileExtraction) -> Self {
        Self {
            rel_path: ext.rel_path.clone(),
            module_name: ext.module_name.clone(),
            is_admitted: ext.is_admitted,
            parse_status: ext.parse_status as u8,
            parse_error_count: ext.parse_error_count,
            symbols: ext
                .symbols
                .iter()
                .map(|s| BashSymbolDto {
                    canonical_key: s.key.to_canonical_string(),
                    name: s.name.clone(),
                    qualified_name: s.qualified_name.clone(),
                    kind: s.kind.clone(),
                    start_line: s.start_line,
                    end_line: s.end_line,
                    header_start_byte: s.header_start_byte,
                    decl_start_byte: s.decl_start_byte,
                    decl_end_byte: s.decl_end_byte,
                    stmt_end_byte: s.stmt_end_byte,
                    name_start_byte: s.name_start_byte,
                    name_end_byte: s.name_end_byte,
                    is_durable: s.identity_stability == IrIdentityStability::DurableCanonical,
                    has_parse_error: s.has_parse_error,
                    fingerprint_str: s.fingerprint.as_ref().map(|f| f.as_storage_string()),
                    is_top_level_unconditional: s.is_top_level_unconditional,
                    is_unique_in_file: s.is_unique_in_file,
                    is_builtin_shadow: s.is_builtin_shadow,
                    body_is_supported_compound: s.body_is_supported_compound,
                    eligible_callable_target: s.eligible_callable_target,
                })
                .collect(),
            unrepresentable_funcs: ext.unrepresentable_funcs.clone(),
            source_sites: ext.source_sites.clone(),
            call_sites: ext.call_sites.clone(),
            first_cd_byte: ext.first_cd_byte,
            has_eval: ext.has_eval,
            first_eval_byte: ext.first_eval_byte,
            has_alias_or_expand_aliases: ext.has_alias_or_expand_aliases,
            has_trap: ext.has_trap,
            has_top_level_return_or_exit: ext.has_top_level_return_or_exit,
            has_unknown_top_level_stmt: ext.has_unknown_top_level_stmt,
            has_any_source_cmd: ext.has_any_source_cmd,
            has_dynamic_unset: ext.has_dynamic_unset,
            has_any_subshell_unset: ext.has_any_subshell_unset,
            unset_names: ext.unset_names.iter().cloned().collect(),
            subshell_taint_spans: ext.subshell_taint_spans.clone(),
            has_nested_or_conditional_or_dup_func: ext.has_nested_or_conditional_or_dup_func,
            has_dirname_shadow: ext.has_dirname_shadow,
            has_top_level_parse_error: ext.has_top_level_parse_error,
            provider_complete: ext.provider_complete,
            body_fp: ext.body_fp.clone(),
            provider_fp: ext.provider_fp.clone(),
            resolution_fp: ext.resolution_fp.clone(),
        }
    }

    pub fn into_extraction(self) -> Result<BashFileExtraction, IrCacheError> {
        let parse_status = match self.parse_status {
            0 => BashParseStatus::Ok,
            1 => BashParseStatus::PartialError,
            2 => BashParseStatus::Failed,
            other => {
                return Err(IrCacheError::Codec(format!(
                    "invalid BashParseStatus code {other}"
                )))
            }
        };
        let mut symbols = Vec::with_capacity(self.symbols.len());
        for s in self.symbols {
            let key = priornoesis_symbol::SymbolKey::from_canonical_string(&s.canonical_key)
                .ok_or_else(|| {
                    IrCacheError::Codec(format!("invalid SymbolKey '{}'", s.canonical_key))
                })?;
            let fingerprint = s.fingerprint_str.as_deref().map(|raw| {
                if let Some(m) = priornoesis_symbol::Fingerprint::parse_ast_v2(raw) {
                    if let Ok(bytes) = hex::decode(&m.hash_hex) {
                        if bytes.len() == 16 {
                            let mut arr = [0u8; 16];
                            arr.copy_from_slice(&bytes);
                            return priornoesis_symbol::Fingerprint::AstV2 {
                                lang: m.lang,
                                normalizer_ver: m.normalizer_ver,
                                grammar_epoch: m.grammar_epoch,
                                blake3_128: arr,
                            };
                        }
                    }
                }
                priornoesis_symbol::Fingerprint::LegacyV1(raw.to_string())
            });
            symbols.push(BashSymbol {
                key,
                name: s.name,
                qualified_name: s.qualified_name,
                kind: s.kind,
                start_line: s.start_line,
                end_line: s.end_line,
                header_start_byte: s.header_start_byte,
                decl_start_byte: s.decl_start_byte,
                decl_end_byte: s.decl_end_byte,
                stmt_end_byte: s.stmt_end_byte,
                name_start_byte: s.name_start_byte,
                name_end_byte: s.name_end_byte,
                identity_stability: if s.is_durable {
                    IrIdentityStability::DurableCanonical
                } else {
                    IrIdentityStability::SnapshotOrdinalOnly
                },
                has_parse_error: s.has_parse_error,
                fingerprint,
                is_top_level_unconditional: s.is_top_level_unconditional,
                is_unique_in_file: s.is_unique_in_file,
                is_builtin_shadow: s.is_builtin_shadow,
                body_is_supported_compound: s.body_is_supported_compound,
                eligible_callable_target: s.eligible_callable_target,
            });
        }
        Ok(BashFileExtraction {
            rel_path: self.rel_path,
            module_name: self.module_name,
            is_admitted: self.is_admitted,
            parse_status,
            parse_error_count: self.parse_error_count,
            symbols,
            unrepresentable_funcs: self.unrepresentable_funcs,
            source_sites: self.source_sites,
            call_sites: self.call_sites,
            first_cd_byte: self.first_cd_byte,
            has_eval: self.has_eval,
            first_eval_byte: self.first_eval_byte,
            has_alias_or_expand_aliases: self.has_alias_or_expand_aliases,
            has_trap: self.has_trap,
            has_top_level_return_or_exit: self.has_top_level_return_or_exit,
            has_unknown_top_level_stmt: self.has_unknown_top_level_stmt,
            has_any_source_cmd: self.has_any_source_cmd,
            has_dynamic_unset: self.has_dynamic_unset,
            has_any_subshell_unset: self.has_any_subshell_unset,
            unset_names: self.unset_names.into_iter().collect(),
            subshell_taint_spans: self.subshell_taint_spans,
            has_nested_or_conditional_or_dup_func: self.has_nested_or_conditional_or_dup_func,
            has_dirname_shadow: self.has_dirname_shadow,
            has_top_level_parse_error: self.has_top_level_parse_error,
            provider_complete: self.provider_complete,
            body_fp: self.body_fp,
            provider_fp: self.provider_fp,
            resolution_fp: self.resolution_fp,
        })
    }
}

#[derive(Eq, PartialEq, Clone, Debug, Archive, RkyvSerialize, RkyvDeserialize)]
struct BashNodeDto {
    canonical_key: String,
    file_path: String,
    module_name: String,
    name: String,
    qualified_name: String,
    kind: String,
    start_line: u32,
    end_line: u32,
    is_module: bool,
    is_durable: bool,
    has_parse_error: bool,
    ast_v2_fp: Option<String>,
    resolution_fp: String,
}

impl BashNodeDto {
    fn compact_fields(&self) -> crate::compact_ir::CompactNodeFields<'_> {
        crate::compact_ir::CompactNodeFields {
            canonical_key: &self.canonical_key,
            module_name: &self.module_name,
            container: None,
            name: &self.name,
            qualified_name: &self.qualified_name,
            kind: &self.kind,
            start_line: self.start_line,
            end_line: self.end_line,
            identity_kind: if self.is_module { NodeIdentityKind::Module } else { NodeIdentityKind::Symbol },
            identity_stability: if self.is_durable {
                IrIdentityStability::DurableCanonical
            } else {
                IrIdentityStability::SnapshotOrdinalOnly
            },
            has_parse_error: self.has_parse_error,
            ast_v2_fp: self.ast_v2_fp.as_deref(),
            resolution_fp: &self.resolution_fp,
            docstring: None,
        }
    }
}


#[derive(Archive, RkyvSerialize, RkyvDeserialize)]
struct BashEdgeDto {
    src: String,
    dst: String,
    relation: u8,
    confidence: u8,
    prov_kind: u8,
    site_file: String,
    site_line: u32,
    evidence: Vec<String>,
}

#[derive(Archive, RkyvSerialize, RkyvDeserialize)]
struct BashUnresDto {
    file: String,
    enclosing_symbol: Option<String>,
    line: u32,
    kind: u8,
    raw_target: String,
    reason_tag: u8,
    reason_text: String,
    candidates: Vec<String>,
}

#[derive(Archive, RkyvSerialize, RkyvDeserialize)]
struct BashFileResolvedDto {
    nodes: Vec<BashNodeDto>,
    edges: Vec<BashEdgeDto>,
    unresolved: Vec<BashUnresDto>,
    rel_path: String,
    module_name: String,
    content_blake3: String,
    body_fp: String,
    resolution_fp: String,
    complete: bool,
    parse_status: String,
    parse_error_count: u32,
    unresolved_count: u32,
    module_deps: Vec<String>,
    waiters: Vec<String>,
}

use crate::bash_lang::{
    ArchivedBashCallKind, ArchivedBashCallSite, ArchivedBashSourceKind, ArchivedBashSourceSite,
    ArchivedBashUnrepresentableFunc,
};

crate::ir_cache::decode_heap_struct! {
    BashFileExtractDto => ArchivedBashFileExtractDto {
        rel_path, module_name, is_admitted, parse_status, parse_error_count, symbols, unrepresentable_funcs,
        source_sites, call_sites, first_cd_byte, has_eval, first_eval_byte, has_alias_or_expand_aliases, has_trap,
        has_top_level_return_or_exit, has_unknown_top_level_stmt, has_any_source_cmd, has_dynamic_unset,
        has_any_subshell_unset, unset_names, subshell_taint_spans, has_nested_or_conditional_or_dup_func,
        has_dirname_shadow, has_top_level_parse_error, provider_complete, body_fp, provider_fp, resolution_fp,
    };
    BashSymbolDto => ArchivedBashSymbolDto {
        canonical_key, name, qualified_name, kind, start_line, end_line, header_start_byte, decl_start_byte,
        decl_end_byte, stmt_end_byte, name_start_byte, name_end_byte, is_durable, has_parse_error, fingerprint_str,
        is_top_level_unconditional, is_unique_in_file, is_builtin_shadow, body_is_supported_compound,
        eligible_callable_target,
    };
    BashUnrepresentableFunc => ArchivedBashUnrepresentableFunc { raw_name, line };
    BashSourceSite => ArchivedBashSourceSite { raw_target, kind, line, start_byte, end_byte };
    BashCallSite => ArchivedBashCallSite {
        enclosing_symbol_idx, raw_target, kind, line, byte_offset, in_subshell_or_pipeline, has_parse_error,
    };
    BashFileResolvedDto => ArchivedBashFileResolvedDto {
        nodes, edges, unresolved, rel_path, module_name, content_blake3, body_fp, resolution_fp, complete,
        parse_status, parse_error_count, unresolved_count, module_deps, waiters,
    };
    BashNodeDto => ArchivedBashNodeDto {
        canonical_key, file_path, module_name, name, qualified_name, kind, start_line, end_line, is_module,
        is_durable, has_parse_error, ast_v2_fp, resolution_fp,
    };
    BashEdgeDto => ArchivedBashEdgeDto { src, dst, relation, confidence, prov_kind, site_file, site_line, evidence };
    BashUnresDto => ArchivedBashUnresDto {
        file, enclosing_symbol, line, kind, raw_target, reason_tag, reason_text, candidates,
    };
}
crate::ir_cache::decode_heap_enum! {
    BashSourceKind => ArchivedBashSourceKind {
        StaticScriptRelative { resolved_rel_path: String },
        Unsupported { is_external_or_missing: bool, is_top_level: bool },
    }
}
crate::ir_cache::decode_heap_enum! {
    BashCallKind => ArchivedBashCallKind {
        StaticWord(word: String),
        PathQualified(path: String),
        Dynamic(raw: String),
        WrapperDispatch { wrapper: String, inner_target: String, inner_is_known_builtin: bool },
    }
}

/// Owned bytes `into_extraction` allocates beyond the consumed DTO: the
/// symbol vector, each parsed `SymbolKey` (substrings of the canonical key),
/// fingerprint parsing (`lang` or legacy text, hash text, 16 decoded bytes)
/// and the unset-name set.
fn bash_parsed_conversion_bytes(
    archived: &ArchivedBashFileExtractDto, acc: &mut crate::ir_cache::DecodeBytes,
) -> Result<(), ResourceBudgetError> {
    acc.rows::<BashSymbol>(archived.symbols.len())?;
    for symbol in archived.symbols.iter() {
        acc.text(&symbol.canonical_key)?;
        if let Some(fp) = symbol.fingerprint_str.as_ref() {
            acc.add(fp.len())?;
            acc.add(32 + 16)?;
        }
    }
    acc.collect_tree::<String, ()>(archived.unset_names.len())
}

/// Owned bytes `decode_bash_resolved_v1` allocates beyond the consumed DTO:
/// the node map with its cloned keys, the edge and unresolved vectors, the
/// unresolved stable sort, the cloned dependency set, the waiter set and
/// the capability labels.
fn bash_resolved_conversion_bytes(
    archived: &ArchivedBashFileResolvedDto, acc: &mut crate::ir_cache::DecodeBytes,
) -> Result<(), ResourceBudgetError> {
    acc.collect_tree::<String, BashNodeDto>(archived.nodes.len())?;
    archived.nodes.iter().try_for_each(|node| acc.text(&node.canonical_key))?;
    acc.rows::<PartitionEdge>(archived.edges.len())?;
    acc.rows::<UnresolvedReference>(archived.unresolved.len())?;
    acc.sort_scratch::<UnresolvedReference>(archived.unresolved.len())?;
    acc.collect_tree::<String, ()>(archived.module_deps.len())?;
    archived.module_deps.iter().try_for_each(|dep| acc.text(dep))?;
    acc.collect_tree::<String, ()>(archived.waiters.len())?;
    acc.add("bash".len() + "ast_v2_local".len() + "bash_ast_v2_cross_file".len())
}

fn decode_bash_parsed_admitted(
    bytes: &[u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
    gov: &mut ResourceGovernor,
    source: bool,
) -> Result<(BashFileExtraction, crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    let (body, rem_blob) = validate_bash_header_capped(bytes, max_blob_bytes, max_total_bytes, decoded_acc)?;
    crate::ir_cache::decode_rkyv_admitted::<BashFileExtractDto, _, _>(
        body, rem_blob, max_total_bytes, decoded_acc, gov, "bash-cached-parsed", source,
        bash_parsed_conversion_bytes, BashFileExtractDto::into_extraction,
    )
}

fn decode_bash_resolved_admitted(
    bytes: &[u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
    gov: &mut ResourceGovernor,
) -> Result<(PerFileResolution, crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    let (body, rem_blob) = validate_bash_header_capped(bytes, max_blob_bytes, max_total_bytes, decoded_acc)?;
    crate::ir_cache::decode_rkyv_admitted::<BashFileResolvedDto, _, _>(
        body, rem_blob, max_total_bytes, decoded_acc, gov, "bash-cached-resolution", false,
        bash_resolved_conversion_bytes, bash_resolution_from_dto,
    )
}

fn validate_bash_header(bytes: &[u8]) -> Result<&[u8], IrCacheError> {
    if bytes.len() < BASH_IR_CACHE_HEADER_LEN || &bytes[..8] != BASH_IR_CACHE_MAGIC {
        return Err(IrCacheError::Codec("invalid BASHIRV magic header".to_string()));
    }
    let parsed_ver = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if parsed_ver != BASH_IR_CACHE_FORMAT_VER {
        return Err(IrCacheError::IncompatiblePartition(format!(
            "Bash cache payload version {parsed_ver} != expected {BASH_IR_CACHE_FORMAT_VER}"
        )));
    }
    Ok(&bytes[BASH_IR_CACHE_HEADER_LEN..])
}

type CacheBudget<'g> = crate::ir_cache::CacheEncodeBudget<'g>;
type CacheBudgetResult<T> = Result<T, crate::ir_cache::CompactCacheLoadError>;

fn bash_header() -> [u8; BASH_IR_CACHE_HEADER_LEN] {
    let mut header = [0u8; BASH_IR_CACHE_HEADER_LEN];
    header[..8].copy_from_slice(BASH_IR_CACHE_MAGIC);
    header[8..12].copy_from_slice(&BASH_IR_CACHE_FORMAT_VER.to_le_bytes());
    header
}

fn bash_source_site(b: &mut CacheBudget<'_>, site: &BashSourceSite) -> CacheBudgetResult<BashSourceSite> {
    Ok(BashSourceSite {
        raw_target: b.string(&site.raw_target)?,
        kind: match &site.kind {
            BashSourceKind::StaticScriptRelative { resolved_rel_path } => {
                BashSourceKind::StaticScriptRelative { resolved_rel_path: b.string(resolved_rel_path)? }
            }
            BashSourceKind::Unsupported { is_external_or_missing, is_top_level } => BashSourceKind::Unsupported {
                is_external_or_missing: *is_external_or_missing,
                is_top_level: *is_top_level,
            },
        },
        line: site.line,
        start_byte: site.start_byte,
        end_byte: site.end_byte,
    })
}

fn bash_call_site(b: &mut CacheBudget<'_>, site: &BashCallSite) -> CacheBudgetResult<BashCallSite> {
    Ok(BashCallSite {
        enclosing_symbol_idx: site.enclosing_symbol_idx,
        raw_target: b.string(&site.raw_target)?,
        kind: match &site.kind {
            BashCallKind::StaticWord(s) => BashCallKind::StaticWord(b.string(s)?),
            BashCallKind::PathQualified(s) => BashCallKind::PathQualified(b.string(s)?),
            BashCallKind::Dynamic(s) => BashCallKind::Dynamic(b.string(s)?),
            BashCallKind::WrapperDispatch { wrapper, inner_target, inner_is_known_builtin } => {
                BashCallKind::WrapperDispatch {
                    wrapper: b.string(wrapper)?,
                    inner_target: b.string(inner_target)?,
                    inner_is_known_builtin: *inner_is_known_builtin,
                }
            }
        },
        line: site.line,
        byte_offset: site.byte_offset,
        in_subshell_or_pipeline: site.in_subshell_or_pipeline,
        has_parse_error: site.has_parse_error,
    })
}

impl BashFileExtractDto {
    /// Budgeted twin of `from_extraction`: each owned allocation is admitted first.
    fn from_extraction_budgeted(b: &mut CacheBudget<'_>, ext: &BashFileExtraction) -> CacheBudgetResult<Self> {
        Ok(Self {
            rel_path: b.string(&ext.rel_path)?,
            module_name: b.string(&ext.module_name)?,
            is_admitted: ext.is_admitted,
            parse_status: ext.parse_status as u8,
            parse_error_count: ext.parse_error_count,
            symbols: b.vec(ext.symbols.iter(), |b, s| Ok(BashSymbolDto {
                canonical_key: b.concat(&s.key.canonical_parts())?,
                name: b.string(&s.name)?,
                qualified_name: b.string(&s.qualified_name)?,
                kind: b.string(&s.kind)?,
                start_line: s.start_line,
                end_line: s.end_line,
                header_start_byte: s.header_start_byte,
                decl_start_byte: s.decl_start_byte,
                decl_end_byte: s.decl_end_byte,
                stmt_end_byte: s.stmt_end_byte,
                name_start_byte: s.name_start_byte,
                name_end_byte: s.name_end_byte,
                is_durable: s.identity_stability == IrIdentityStability::DurableCanonical,
                has_parse_error: s.has_parse_error,
                fingerprint_str: s.fingerprint.as_ref().map(|f| b.fingerprint_storage(f)).transpose()?,
                is_top_level_unconditional: s.is_top_level_unconditional,
                is_unique_in_file: s.is_unique_in_file,
                is_builtin_shadow: s.is_builtin_shadow,
                body_is_supported_compound: s.body_is_supported_compound,
                eligible_callable_target: s.eligible_callable_target,
            }))?,
            unrepresentable_funcs: b.vec(ext.unrepresentable_funcs.iter(), |b, f| Ok(BashUnrepresentableFunc {
                raw_name: b.string(&f.raw_name)?,
                line: f.line,
            }))?,
            source_sites: b.vec(ext.source_sites.iter(), bash_source_site)?,
            call_sites: b.vec(ext.call_sites.iter(), bash_call_site)?,
            first_cd_byte: ext.first_cd_byte,
            has_eval: ext.has_eval,
            first_eval_byte: ext.first_eval_byte,
            has_alias_or_expand_aliases: ext.has_alias_or_expand_aliases,
            has_trap: ext.has_trap,
            has_top_level_return_or_exit: ext.has_top_level_return_or_exit,
            has_unknown_top_level_stmt: ext.has_unknown_top_level_stmt,
            has_any_source_cmd: ext.has_any_source_cmd,
            has_dynamic_unset: ext.has_dynamic_unset,
            has_any_subshell_unset: ext.has_any_subshell_unset,
            unset_names: b.vec(ext.unset_names.iter(), |b, name| b.string(name))?,
            subshell_taint_spans: b.vec(ext.subshell_taint_spans.iter(), |_, span| Ok(*span))?,
            has_nested_or_conditional_or_dup_func: ext.has_nested_or_conditional_or_dup_func,
            has_dirname_shadow: ext.has_dirname_shadow,
            has_top_level_parse_error: ext.has_top_level_parse_error,
            provider_complete: ext.provider_complete,
            body_fp: b.string(&ext.body_fp)?,
            provider_fp: b.string(&ext.provider_fp)?,
            resolution_fp: b.string(&ext.resolution_fp)?,
        })
    }
}

fn encode_bash_parsed_admitted(
    ext: &BashFileExtraction,
    gov: &mut crate::resource::ResourceGovernor,
) -> CacheBudgetResult<(Vec<u8>, crate::resource::AdmissionGuard)> {
    let mut b = CacheBudget::new(gov, "bash-cache-parsed-dto")?;
    let dto = BashFileExtractDto::from_extraction_budgeted(&mut b, ext)?;
    let encoded = b.encode(&dto, &bash_header());
    drop(dto);
    drop(b);
    encoded
}

/// Budgeted twin of `bash_declaration_nodes`; insertion order and duplicate
/// handling match `BTreeMap::from_iter` (the last row for a key wins).
fn bash_declaration_nodes_budgeted(
    b: &mut CacheBudget<'_>,
    ext: &BashFileExtraction,
) -> CacheBudgetResult<BTreeMap<String, BashNodeDto>> {
    let path = &ext.rel_path;
    let sources = std::iter::once(None).chain(ext.symbols.iter().map(Some));
    b.tree_map(sources, |b, symbol| {
        let key = match symbol {
            Some(symbol) => b.concat(&symbol.key.canonical_parts())?,
            None => b.concat(&[path, "::<module>#module"])?,
        };
        let fingerprint = symbol
            .and_then(|symbol| symbol.fingerprint.as_ref())
            .map(|value| b.fingerprint_storage(value))
            .transpose()?;
        let fields = bash_node_fields(ext, &key, symbol, fingerprint.as_deref());
        let node = BashNodeDto {
            file_path: b.string(path)?,
            module_name: b.string(fields.module_name)?,
            name: b.string(fields.name)?,
            qualified_name: b.string(fields.qualified_name)?,
            kind: b.string(fields.kind)?,
            start_line: fields.start_line,
            end_line: fields.end_line,
            is_module: fields.identity_kind == NodeIdentityKind::Module,
            is_durable: fields.identity_stability == IrIdentityStability::DurableCanonical,
            has_parse_error: fields.has_parse_error,
            resolution_fp: b.string(fields.resolution_fp)?,
            ast_v2_fp: fingerprint,
            canonical_key: b.string(&key)?,
        };
        Ok((key, node))
    })
}

fn bash_unresolved_dto(b: &mut CacheBudget<'_>, u: &UnresolvedReference) -> CacheBudgetResult<BashUnresDto> {
    let (tag, text, candidates) = match &u.reason {
        UnresolvedRefReason::ExternalOrMissingModule => (0, String::new(), Vec::new()),
        UnresolvedRefReason::UnboundName => (1, String::new(), Vec::new()),
        UnresolvedRefReason::DynamicCallee => (2, String::new(), Vec::new()),
        UnresolvedRefReason::AmbiguousTarget { candidates } => (3, String::new(), b.strings(candidates)?),
        UnresolvedRefReason::ParseErrorInSite => (4, String::new(), Vec::new()),
        UnresolvedRefReason::ReExportCycle => (5, String::new(), Vec::new()),
        UnresolvedRefReason::DynamicImportOrRequire => (6, String::new(), Vec::new()),
        UnresolvedRefReason::UnrepresentableSymbolName => (7, String::new(), Vec::new()),
        other => (8, b.debug_string(other)?, Vec::new()),
    };
    Ok(BashUnresDto {
        file: b.string(&u.file)?,
        enclosing_symbol: b.opt_string(u.enclosing_symbol.as_deref())?,
        line: u.line,
        kind: u.kind as u8,
        raw_target: b.string(&u.raw_target)?,
        reason_tag: tag,
        reason_text: text,
        candidates,
    })
}

/// Governed Bash cache row. Metadata, the parsed payload, declaration nodes and
/// the resolved payload are each admitted before allocation.
fn encode_cache_row_admitted(
    rel: &str, ext: &BashFileExtraction,
    res: &PerFileResolution<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>, impl DependencyKeyRows>,
    gov: &mut crate::resource::ResourceGovernor,
) -> CacheBudgetResult<crate::ir_cache::AdmittedCacheRow> {
    let summary = res.file_summary.as_ref().ok_or_else(|| {
        IrCacheError::Integrity(format!("missing FileIrSummary for '{rel}'"))
    })?;
    let mut meta = CacheBudget::new(gov, "bash-cache-row-meta")?;
    let rel_path = meta.string(rel)?;
    let content_blake3 = meta.string(&ext.body_fp)?;
    let body_fp = meta.string(&ext.body_fp)?;
    let file_resolution_fp = meta.string(&ext.provider_fp)?;
    let resolution_fp = meta.string(&ext.resolution_fp)?;
    let parse_status = meta.string(ext.parse_status.as_str())?;
    let forward_file_deps = meta.tree_set(res.deps.keys().map(String::as_str))?;
    let unresolved_waiter_keys = meta.tree_set(res.waiters.keys().map(String::as_str))?;
    let meta_guard = meta.into_guard();
    let (parsed_payload, parsed_guard) = encode_bash_parsed_admitted(ext, gov)?;
    let mut b = CacheBudget::new(gov, "bash-cache-resolved-dto")?;
    let nodes = bash_declaration_nodes_budgeted(&mut b, ext)?;
    let dto = BashFileResolvedDto {
        nodes: b.vec(nodes.into_values(), |_, node| Ok(node))?,
        edges: b.vec(res.edges.as_ref().iter(), |b, e| Ok(BashEdgeDto {
            src: b.string(&e.src)?,
            dst: b.string(&e.dst)?,
            relation: e.fields().relation as u8,
            confidence: e.fields().confidence as u8,
            prov_kind: match e.fields().kind {
                EdgeProvenanceKind::LexicalDirectCall => 0,
                EdgeProvenanceKind::ImportedDirectCall => 1,
                EdgeProvenanceKind::RelativeImportModule => 2,
                _ => 0,
            },
            site_file: b.string(&e.site_file)?,
            site_line: e.site_line,
            evidence: b.strings(&e.evidence)?,
        }))?,
        unresolved: b.vec(res.unresolved.as_ref().iter(), bash_unresolved_dto)?,
        rel_path: b.string(&summary.rel_path)?,
        module_name: b.string(&summary.module_name)?,
        content_blake3: b.string(&summary.content_blake3)?,
        body_fp: b.string(&summary.body_fp)?,
        resolution_fp: b.string(&summary.resolution_fp)?,
        complete: summary.resolution_completeness == IrResolutionCompleteness::Complete,
        parse_status: b.string(&summary.capability.parse_status)?,
        parse_error_count: summary.parse_error_count,
        unresolved_count: summary.capability.unresolved_references,
        module_deps: b.vec_counted(res.deps.keys().count(), res.deps.keys(), |b, d| b.string(d))?,
        waiters: b.vec_counted(res.waiters.keys().count(), res.waiters.keys(), |b, w| b.string(w))?,
    };
    let encoded = b.encode(&dto, &bash_header());
    drop(dto);
    drop(b);
    let (resolved_payload, resolved_guard) = encoded?;
    crate::ir_cache::AdmittedCacheRow::new(
        ExportedPartitionFile {
            rel_path,
            partition: "bash",
            content_blake3,
            body_fp,
            file_resolution_fp,
            resolution_fp,
            resolution_completeness: crate::ir_cache::completeness_str(summary.resolution_completeness),
            parse_status,
            parse_error_count: ext.parse_error_count,
            has_wildcard_import: false,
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
    rel: &str, ext: &BashFileExtraction, res: &PerFileResolution<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>, impl DependencyKeyRows>,
) -> Result<ExportedPartitionFile, IrCacheError> {
    let parsed_payload = encode_bash_parsed_v1(ext)?;
    let resolved_payload = encode_bash_resolved_v1(res)?;
    let summary = res.file_summary.as_ref().ok_or_else(|| {
        IrCacheError::Integrity(format!("missing FileIrSummary for '{rel}'"))
    })?;
    Ok(ExportedPartitionFile {
        rel_path: rel.to_owned(),
        partition: "bash",
        content_blake3: ext.body_fp.clone(),
        body_fp: ext.body_fp.clone(),
        file_resolution_fp: ext.provider_fp.clone(),
        resolution_fp: ext.resolution_fp.clone(),
        resolution_completeness: crate::ir_cache::completeness_str(
            summary.resolution_completeness,
        ),
        parse_status: ext.parse_status.as_str().to_string(),
        parse_error_count: ext.parse_error_count,
        has_wildcard_import: false,
        parsed_payload,
        resolved_payload,
        forward_file_deps: res.deps.keys().cloned().collect(),
        dep_group: None,
        unresolved_waiter_keys: res.waiters.keys().cloned().collect(),
    })
}

#[cfg(any(test, feature = "compact-test-support"))]
fn encode_bash_parsed_v1(ext: &BashFileExtraction) -> Result<Vec<u8>, IrCacheError> {
    let dto = BashFileExtractDto::from_extraction(ext);
    let body = crate::ir_cache::encode_rkyv(&dto)?;
    let mut out = Vec::with_capacity(BASH_IR_CACHE_HEADER_LEN + body.len());
    out.extend_from_slice(BASH_IR_CACHE_MAGIC);
    out.extend_from_slice(&BASH_IR_CACHE_FORMAT_VER.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

fn validate_bash_header_capped<'a>(
    bytes: &'a [u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
) -> Result<(&'a [u8], usize), IrCacheError> {
    if bytes.len() > max_blob_bytes {
        return Err(IrCacheError::CapExceeded(format!(
            "Bash cache blob {} bytes exceeds max_blob_bytes {}",
            bytes.len(),
            max_blob_bytes
        )));
    }
    let body = validate_bash_header(bytes)?;
    *decoded_acc = decoded_acc.saturating_add(BASH_IR_CACHE_HEADER_LEN);
    if *decoded_acc > max_total_bytes {
        return Err(IrCacheError::CapExceeded(format!(
            "total decoded IR cache bytes {} exceeds limit {}",
            *decoded_acc, max_total_bytes
        )));
    }
    Ok((body, max_blob_bytes - BASH_IR_CACHE_HEADER_LEN))
}
#[cfg(any(test, feature = "compact-test-support"))]

fn decode_bash_parsed_v1(
    bytes: &[u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
) -> Result<BashFileExtraction, IrCacheError> {
    let (body, rem_blob) =
        validate_bash_header_capped(bytes, max_blob_bytes, max_total_bytes, decoded_acc)?;
    let dto: BashFileExtractDto =
        decode_rkyv(body, rem_blob, max_total_bytes, decoded_acc)?;
    dto.into_extraction()
}

#[cfg(any(test, feature = "compact-test-support"))]
fn encode_bash_resolved_v1(res: &PerFileResolution<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>, impl DependencyKeyRows>) -> Result<Vec<u8>, IrCacheError> {
    let summary = res.file_summary.as_ref().ok_or_else(|| {
        IrCacheError::Integrity("missing FileIrSummary during BASHIRV encode".to_string())
    })?;
    let dto = BashFileResolvedDto {
        nodes: res.nodes.values().cloned().collect(),
        edges: res
            .edges
            .as_ref()
            .iter()
            .map(|e| BashEdgeDto {
                src: e.src.clone(),
                dst: e.dst.clone(),
                relation: e.fields().relation as u8,
                confidence: e.fields().confidence as u8,
                prov_kind: match e.fields().kind {
                    EdgeProvenanceKind::LexicalDirectCall => 0,
                    EdgeProvenanceKind::ImportedDirectCall => 1,
                    EdgeProvenanceKind::RelativeImportModule => 2,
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
                let (tag, text, cands) = match &u.reason {
                    UnresolvedRefReason::ExternalOrMissingModule => (0, String::new(), Vec::new()),
                    UnresolvedRefReason::UnboundName => (1, String::new(), Vec::new()),
                    UnresolvedRefReason::DynamicCallee => (2, String::new(), Vec::new()),
                    UnresolvedRefReason::AmbiguousTarget { candidates } => {
                        (3, String::new(), candidates.clone())
                    }
                    UnresolvedRefReason::ParseErrorInSite => (4, String::new(), Vec::new()),
                    UnresolvedRefReason::ReExportCycle => (5, String::new(), Vec::new()),
                    UnresolvedRefReason::DynamicImportOrRequire => (6, String::new(), Vec::new()),
                    UnresolvedRefReason::UnrepresentableSymbolName => {
                        (7, String::new(), Vec::new())
                    }
                    other => (8, format!("{other:?}"), Vec::new()),
                };
                BashUnresDto {
                    file: u.file.clone(),
                    enclosing_symbol: u.enclosing_symbol.clone(),
                    line: u.line,
                    kind: u.kind as u8,
                    raw_target: u.raw_target.clone(),
                    reason_tag: tag,
                    reason_text: text,
                    candidates: cands,
                }
            })
            .collect(),
        rel_path: summary.rel_path.clone(),
        module_name: summary.module_name.clone(),
        content_blake3: summary.content_blake3.clone(),
        body_fp: summary.body_fp.clone(),
        resolution_fp: summary.resolution_fp.clone(),
        complete: summary.resolution_completeness == IrResolutionCompleteness::Complete,
        parse_status: summary.capability.parse_status.clone(),
        parse_error_count: summary.parse_error_count,
        unresolved_count: summary.capability.unresolved_references,
        module_deps: res.deps.keys().cloned().collect(),
        waiters: res.waiters.keys().cloned().collect(),
    };
    let body = crate::ir_cache::encode_rkyv(&dto)?;
    let mut out = Vec::with_capacity(BASH_IR_CACHE_HEADER_LEN + body.len());
    out.extend_from_slice(BASH_IR_CACHE_MAGIC);
    out.extend_from_slice(&BASH_IR_CACHE_FORMAT_VER.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}
#[cfg(any(test, feature = "compact-test-support"))]

fn decode_bash_resolved_v1(
    bytes: &[u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
) -> Result<PerFileResolution, IrCacheError> {
    let (body, rem_blob) =
        validate_bash_header_capped(bytes, max_blob_bytes, max_total_bytes, decoded_acc)?;
    let dto: BashFileResolvedDto =
        decode_rkyv(body, rem_blob, max_total_bytes, decoded_acc)?;
    bash_resolution_from_dto(dto)
}

fn bash_resolution_from_dto(dto: BashFileResolvedDto) -> Result<PerFileResolution, IrCacheError> {
    let nodes = dto.nodes.into_iter().map(|node| {
        (node.canonical_key.clone(), node)
    }).collect();

    let mut edges = Vec::with_capacity(dto.edges.len());
    for e in dto.edges {
        let relation = match e.relation {
            0 => RelationKind::Calls,
            1 => RelationKind::ImportsFrom,
            other => {
                return Err(IrCacheError::Codec(format!(
                    "invalid Bash RelationKind {other}"
                )))
            }
        };
        let confidence = match e.confidence {
            0 => Confidence::Extracted,
            1 => Confidence::Inferred,
            other => {
                return Err(IrCacheError::Codec(format!(
                    "invalid Bash Confidence {other}"
                )))
            }
        };
        let prov_kind = match e.prov_kind {
            0 => EdgeProvenanceKind::LexicalDirectCall,
            1 => EdgeProvenanceKind::ImportedDirectCall,
            2 => EdgeProvenanceKind::RelativeImportModule,
            other => {
                return Err(IrCacheError::Codec(format!(
                    "invalid Bash EdgeProvenanceKind {other}"
                )))
            }
        };
        edges.push(PartitionEdge::new(
            e.src, e.dst, relation, prov_kind, e.site_file, e.site_line, e.evidence,
        ).with_confidence(confidence));
    }
    let mut unresolved = Vec::with_capacity(dto.unresolved.len());
    for u in dto.unresolved {
        let kind = match u.kind {
            0 => UnresolvedRefKind::Import,
            1 => UnresolvedRefKind::Call,
            2 => UnresolvedRefKind::Inheritance,
            3 => UnresolvedRefKind::Reference,
            other => {
                return Err(IrCacheError::Codec(format!(
                    "invalid Bash UnresolvedRefKind {other}"
                )))
            }
        };
        let reason = match u.reason_tag {
            0 => UnresolvedRefReason::ExternalOrMissingModule,
            1 => UnresolvedRefReason::UnboundName,
            2 => UnresolvedRefReason::DynamicCallee,
            3 => UnresolvedRefReason::AmbiguousTarget {
                candidates: u.candidates,
            },
            4 => UnresolvedRefReason::ParseErrorInSite,
            5 => UnresolvedRefReason::ReExportCycle,
            6 => UnresolvedRefReason::DynamicImportOrRequire,
            7 => UnresolvedRefReason::UnrepresentableSymbolName,
            other => {
                return Err(IrCacheError::Codec(format!(
                    "invalid Bash UnresolvedRefReason tag {other}"
                )))
            }
        };
        unresolved.push(UnresolvedReference {
            file: u.file,
            enclosing_symbol: u.enclosing_symbol,
            line: u.line,
            kind,
            raw_target: u.raw_target,
            reason,
        });
    }
    unresolved.sort();
    unresolved.dedup();
    let unresolved_count = unresolved.len() as u32;

    let deps: BTreeSet<String> = dto.module_deps.iter().cloned().collect();
    let waiters: BTreeSet<String> = dto.waiters.into_iter().collect();
    let summary = FileIrSummary {
        rel_path: dto.rel_path,
        module_name: dto.module_name,
        content_blake3: dto.content_blake3,
        body_fp: dto.body_fp,
        resolution_fp: dto.resolution_fp,
        resolution_completeness: if dto.complete {
            IrResolutionCompleteness::Complete
        } else {
            IrResolutionCompleteness::ConservativeApproximate
        },
        has_wildcard_import: false,
        parse_error_count: dto.parse_error_count,
        capability: FileCapability {
            language: "bash".to_string(),
            analysis_tier: 1,
            parse_status: dto.parse_status,
            symbol_resolution: "ast_v2_local".to_string(),
            call_graph: "bash_ast_v2_cross_file".to_string(),
            unresolved_references: unresolved_count,
        },
    };
    Ok(PerFileResolution {
        nodes,
        edges,
        unresolved,
        file_summary: Some(summary),
        deps,
        waiters,
    })
}

#[cfg(test)]
pub(crate) fn decode_bash_parsed_dto_for_test(bytes: &[u8]) -> BashFileExtractDto {
    let body = validate_bash_header(bytes).unwrap();
    let mut acc = 0usize;
    decode_rkyv(body, usize::MAX, usize::MAX, &mut acc).unwrap()
}

#[cfg(test)]
pub(crate) fn encode_bash_parsed_dto_for_test(dto: &BashFileExtractDto) -> Vec<u8> {
    let body = crate::ir_cache::encode_rkyv(dto).unwrap();
    let mut out = Vec::with_capacity(BASH_IR_CACHE_HEADER_LEN + body.len());
    out.extend_from_slice(BASH_IR_CACHE_MAGIC);
    out.extend_from_slice(&BASH_IR_CACHE_FORMAT_VER.to_le_bytes());
    out.extend_from_slice(&body);
    out
}

#[cfg(test)]
mod d2_codec_tests {
    use super::*;

    #[test]
    fn p2d_def015d_bash_header_12byte_cap_accounting() {
        let mut srcs = BTreeMap::new();
        srcs.insert(
            "bin/run.sh".to_string(),
            b"#!/usr/bin/env bash\nfoo() { echo hi; }\nfoo\n".to_vec(),
        );
        let bb = BashGraphBuilder::build_from_sources(&srcs);
        let entries = bb.export_cache_entries().unwrap();
        let entry = &entries[0];
        let parsed_len = entry.parsed_payload.len();
        let resolved_len = entry.resolved_payload.len();
        assert!(parsed_len > BASH_IR_CACHE_HEADER_LEN);
        assert!(resolved_len > BASH_IR_CACHE_HEADER_LEN);

        // Exact limit including 12-byte header succeeds
        let mut ok_acc = 0usize;
        assert!(decode_bash_parsed_v1(
            &entry.parsed_payload,
            parsed_len,
            parsed_len,
            &mut ok_acc,
        )
        .is_ok());
        assert_eq!(ok_acc, parsed_len);

        // 1 byte tighter than full header+body fails with CapExceeded
        let mut fail_blob_acc = 0usize;
        assert!(matches!(
            decode_bash_parsed_v1(
                &entry.parsed_payload,
                parsed_len - 1,
                usize::MAX,
                &mut fail_blob_acc,
            ),
            Err(IrCacheError::CapExceeded(_))
        ));
        let mut fail_total_acc = 0usize;
        assert!(matches!(
            decode_bash_resolved_v1(
                &entry.resolved_payload,
                usize::MAX,
                resolved_len - 1,
                &mut fail_total_acc,
            ),
            Err(IrCacheError::CapExceeded(_))
        ));
    }
}

struct BashExport {
    module_name: String,
    symbols: Vec<BashSymbol>,
    unset_names: BTreeSet<String>,
    source_sites: Vec<BashSourceSite>,
    provider_complete: bool,
    blocks_sources: bool,
    taints_caller: bool,
}

impl BashExport {
    fn from_extraction(ext: BashFileExtraction) -> (String, Self) {
        let export = Self {
            blocks_sources: local_blocks_source_admission(&ext),
            taints_caller: file_taints_caller_source_env(&ext),
            module_name: ext.module_name,
            symbols: ext.symbols,
            unset_names: ext.unset_names,
            source_sites: ext.source_sites,
            provider_complete: ext.provider_complete,
        };
        (ext.rel_path, export)
    }

    fn view(&self) -> BashProvider<'_> {
        BashProvider {
            module_name: &self.module_name,
            symbols: &self.symbols,
            unset_names: &self.unset_names,
            source_sites: &self.source_sites,
            provider_complete: self.provider_complete,
            blocks_sources: self.blocks_sources,
            taints_caller: self.taints_caller,
        }
    }
}

mod compact_driver {
    use super::*;
    use crate::compact_ir::CompactGraphSink;
    use crate::export_index::{FileExportSummaries, SummaryCapacity};
    use crate::ir_cache::CacheRowVisitor;
    use crate::partition_driver::{
        admit_working_set, compact_error, declaration_file,
        DependencySink, LanguagePartitionDriver, RustBatchScratch,
        SourceBatch, SourceBatches,
    };
    use crate::publish::PublishError;
    use crate::resource::{ResourceBudgetError, ResourceGovernor};
    use crate::workspace_ir::PartitionKind;
    use std::mem::size_of;

    pub(crate) struct BashPartitionDriver {
        parser: Option<Parser>,
        exports: FileExportSummaries<BashExport>,
    }

    impl Default for BashPartitionDriver {
        fn default() -> Self {
            Self { parser: new_bash_parser(), exports: FileExportSummaries::default() }
        }
    }

    fn provider_capacity(provider: BashProvider<'_>) -> Result<SummaryCapacity, ResourceBudgetError> {
        let mut bytes = SummaryCapacity::default();
        bytes.add(provider.module_name.len())?;
        for symbol in provider.symbols {
            bytes.add(size_of::<BashSymbol>())?;
            bytes.key(&symbol.key)?;
            bytes.texts([&symbol.name, &symbol.qualified_name, &symbol.kind])?;
            bytes.fingerprint(&symbol.fingerprint)?;
        }
        for name in provider.unset_names {
            bytes.add(size_of::<String>() + 64)?;
            bytes.text(name)?;
        }
        Ok(bytes)
    }

    impl BashPartitionDriver {
        fn parse(&mut self, batch: &SourceBatch<'_>, scratch: &mut RustBatchScratch)
            -> Result<BashFileExtraction, ResourceBudgetError>
        {
            let tree = parse_bash_tree(self.parser.as_mut(), batch.bytes());
            if let Some(tree) = &tree {
                scratch.admit_syntax(tree.root_node(), |node| match node.kind() {
                    "function_definition" => size_of::<BashSymbol>() + size_of::<crate::compact_ir::CompactNodeFields<'_>>()
                        + size_of::<BashUnrepresentableFunc>() + 2 * size_of::<String>(),
                    "command" | "declaration_command" | "unset_command" =>
                        size_of::<BashCallSite>() + size_of::<BashSourceSite>() + size_of::<String>(),
                    "subshell" | "pipeline" => size_of::<(usize, usize)>(),
                    _ => 0,
                }, |kind| matches!(kind, "command_name" | "concatenation" | "raw_string" | "string"
                    | "command_substitution" | "expansion" | "simple_expansion"))?;
            }
            let ext = crate::bash_lang::extract_bash_file_from_tree_admitted(
                &batch.entry.rel_path, batch.bytes(), tree.as_ref(), Some(scratch),
            );
            drop(tree);
            if let Some(parser) = self.parser.as_mut() {
                parser.reset();
            }
            ext
        }
    }

    fn insert_bash_export(
        exports: &mut FileExportSummaries<BashExport>, ext: BashFileExtraction, gov: &mut ResourceGovernor,
    ) -> Result<(), ResourceBudgetError> {
        let (path, export) = BashExport::from_extraction(ext);
        let mut bytes = provider_capacity(export.view())?;
        bytes.text(&export.module_name)?;
        let symbol_slack = export.symbols.capacity() - export.symbols.len();
        bytes.add(crate::partition_driver::mul_work(symbol_slack, size_of::<BashSymbol>(), "bash-symbol-slack")?)?;
        bytes.rows(&export.source_sites)?;
        for site in &export.source_sites {
            bytes.text(&site.raw_target)?;
            if let BashSourceKind::StaticScriptRelative { resolved_rel_path } = &site.kind {
                bytes.text(resolved_rel_path)?;
            }
        }
        exports.insert(export, |_| std::borrow::Cow::Owned(path), bytes, gov)
    }

    fn admit_bash_cycles(
        exports: &FileExportSummaries<BashExport>, gov: &mut ResourceGovernor,
    ) -> Result<crate::resource::AdmissionGuard, ResourceBudgetError> {
        let mut cycle_capacity = SummaryCapacity::default();
        for (path, export) in exports.iter() {
            cycle_capacity.add(path.len() + 2 * size_of::<String>() + 192)?;
            cycle_capacity.add(crate::partition_driver::mul_work(export.source_sites.len(), 96, "bash-cycle")?)?;
        }
        admit_working_set(gov, "bash-source-cycle", &[(1, cycle_capacity.bytes())])
    }

    fn admit_bash_resolution(
        ext: &BashFileExtraction, exports: &FileExportSummaries<BashExport>, source_len: usize,
        gov: &mut ResourceGovernor,
    ) -> Result<crate::resource::AdmissionGuard, ResourceBudgetError> {
        if gov.uses_exact_vec_layouts() {
            const RESOURCE: &str = "bash-resolver";
            use crate::partition_driver::{add_work, mul_work};
            let module_key = |path: &str| {
                let len = add_work(path.len(), "::<module>#module".len(), RESOURCE)?;
                Ok::<_, ResourceBudgetError>(mul_work(2, len, RESOURCE)?.max(8))
            };
            let local_module = module_key(&ext.rel_path)?;
            let longest_caller = ext.symbols.iter().try_fold(local_module, |max, symbol| {
                let width = symbol.key.canonical_parts().into_iter()
                    .try_fold(0, |len, part| add_work(len, part.len(), RESOURCE))?;
                Ok::<_, ResourceBudgetError>(max.max(width))
            })?;
            let mut longest_target = 0;
            let mut spelling = 0;
            for site in &ext.source_sites {
                spelling = spelling.max(site.raw_target.len());
                if let BashSourceKind::StaticScriptRelative { resolved_rel_path } = &site.kind {
                    if exports.get(resolved_rel_path).is_some() {
                        longest_target = longest_target.max(module_key(resolved_rel_path)?);
                    }
                }
            }
            for site in &ext.call_sites {
                spelling = spelling.max(site.raw_target.len());
                if let BashCallKind::StaticWord(name) = &site.kind {
                    spelling = spelling.max(name.len());
                }
            }
            for symbol in &ext.unrepresentable_funcs {
                spelling = spelling.max(symbol.raw_name.len());
            }
            let mut summary = SummaryCapacity::default();
            summary.texts([&ext.rel_path, &ext.module_name, &ext.body_fp, &ext.body_fp, &ext.resolution_fp])?;
            for text in ["bash", "ast_v2_local", "bash_ast_v2_cross_file", ext.parse_status.as_str()] {
                summary.add(text.len())?;
            }
            // One current edge or diagnostic can coexist with the module key
            // and the two current caller spellings. Candidate buffers and
            // transferred output have their own owners.
            return admit_working_set(gov, RESOURCE, &[
                (1, local_module), (2, longest_caller), (1, longest_target),
                (1, ext.rel_path.len()), (1, spelling), (1, size_of::<String>()),
                (1, summary.bytes()),
            ]);
        }
        let mut providers = provider_capacity(BashProvider::from_extraction(ext))?;
        for site in &ext.source_sites {
            if let BashSourceKind::StaticScriptRelative { resolved_rel_path } = &site.kind {
                if let Some(export) = exports.get(resolved_rel_path) {
                    providers.add(provider_capacity(export.view())?.bytes())?;
                }
            }
        }
        admit_working_set(gov, "bash-resolver", &[
            (4, providers.bytes()), (4, source_len),
            (ext.source_sites.len(), 2 * ext.rel_path.len() + 160),
        ])
    }

    pub(crate) fn resolve_cached_bash_edits(
        rows: &mut Vec<HydratedPartitionFile>, batches: &SourceBatches<'_>,
        limits: priornoesis_storage::IrCacheLimits, gov: &mut ResourceGovernor,
    ) -> Result<(usize, usize), crate::ir_cache::CompactCacheLoadError> {
        use crate::dep_store::{CompactFileId, DependencyStore, GenerationFileReconciliation};
        use crate::ir_cache::{cache_reconcile_error, cached_explicit_dependencies};
        use crate::resource::AdmissionGuard;

        let previous = crate::ir_cache::rebuild_partition_rows(rows, batches, crate::workspace_ir::PartitionKind::Bash);
        let live_count = batches.entries(PartitionKind::Bash).count();
        let _plan = admit_working_set(gov, "bash-cached-edit-plan", &[
            (previous.len(), size_of::<&str>() + size_of::<bool>() + 192),
            (live_count, size_of::<HydratedPartitionFile>() + size_of::<&str>()
                + size_of::<(Vec<u8>, AdmissionGuard)>() + 768),
        ])?;
        let old_paths: Vec<_> = previous.iter().map(|row| row.rel_path.as_str()).collect();
        let live: Vec<_> = batches.entries(PartitionKind::Bash).collect();
        let new_paths: Vec<_> = live.iter().map(|entry| entry.rel_path.as_str()).collect();
        let names = GenerationFileReconciliation::from_sorted_canonical_paths(&old_paths, &new_paths, gov)
            .map_err(cache_reconcile_error)?;
        let surviving = names.surviving_new_file_bitset(gov).map_err(cache_reconcile_error)?;
        let old_deps = cached_explicit_dependencies(&old_paths,
            previous.iter().enumerate().map(|(index, row)| (index, &row.expected_file_deps)), gov)?;
        let old_shared = |i| names.old_to_shared(CompactFileId(i as u32)).expect("bound old Bash path");
        let new_shared = |i| names.new_to_shared(CompactFileId(i as u32)).expect("bound current Bash path");
        let to_new = |shared| names.shared_to_new(shared).map(|file| file.0 as usize);
        let shared_path = |path: &str| new_paths.binary_search(&path).ok().map(new_shared)
            .or_else(|| old_paths.binary_search(&path).ok().map(old_shared));

        let mut old_approximate = Vec::with_capacity(previous.len());
        let mut old_exports = FileExportSummaries::default();
        let mut decoded = 0;
        for row in &previous {
            let ((ext, resolved), _file_guard) =
                decode_verified_bash_file_admitted(row, limits, &mut decoded, gov)?;
            old_approximate.push(is_file_approx_or_tainted(&ext, resolved.file_summary.as_ref()));
            insert_bash_export(&mut old_exports, ext, gov)?;
        }
        let old_cycle_hold = admit_bash_cycles(&old_exports, gov)?;
        let old_cycles = compute_bash_cycles(&old_exports, BashExport::view);
        drop(old_exports);

        let mut providers = BTreeSet::new();
        let mut approximate = BTreeSet::new();
        for (index, path) in old_paths.iter().enumerate() {
            if new_paths.binary_search(path).is_err() {
                providers.insert(old_shared(index));
                if old_approximate[index] {
                    approximate.insert(old_shared(index));
                }
            }
        }
        let mut parser = BashPartitionDriver::default();
        let mut exports = FileExportSummaries::default();
        let mut edits = BTreeMap::new();
        let mut dirty = BTreeSet::new();
        for (index, entry) in live.into_iter().enumerate() {
            let old = old_paths.binary_search(&entry.rel_path.as_str()).ok();
            let cached = old.map(|old| &previous[old]);
            let unchanged = cached.is_some_and(|row| {
                let mut digest = [0; 32];
                hex::decode_to_slice(&row.content_blake3, &mut digest).is_ok()
                    && digest == entry.content_blake3
            });
            if let Some(row) = cached.filter(|_| unchanged) {
                let parsed_bytes = row.parsed_payload_admitted(limits, gov)?;
                let (ext, _decode) = decode_bash_parsed_admitted(
                    &parsed_bytes, limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut 0, gov, false,
                )?;
                drop(parsed_bytes);
                insert_bash_export(&mut exports, ext, gov)?;
            } else {
                let batch = batches.read_batch(entry, gov)?;
                let mut scratch = batch.rust_scratch(gov)?;
                let ext = parser.parse(&batch, &mut scratch)?;
                if cached.is_none_or(|row| row.file_resolution_fp != ext.provider_fp) {
                    providers.insert(new_shared(index));
                }
                if old.is_some_and(|i| old_approximate[i]) || is_file_approx_or_tainted(&ext, None) {
                    approximate.insert(new_shared(index));
                }
                let (payload, hold) = encode_bash_parsed_admitted(&ext, gov)?;
                edits.insert(index, (payload, hold));
                dirty.insert(index);
                insert_bash_export(&mut exports, ext, gov)?;
            }
        }
        let _cycle_hold = admit_bash_cycles(&exports, gov)?;
        let cycles = compute_bash_cycles(&exports, BashExport::view);
        let cycle_changes: BTreeSet<_> = old_cycles.symmetric_difference(&cycles)
            .filter_map(|path| shared_path(path)).collect();
        drop(old_cycles);
        drop(old_cycle_hold);

        for (index, row) in previous.iter().enumerate() {
            let Some(current) = to_new(old_shared(index)) else { continue };
            let dependency = row.expected_file_deps.iter().any(|path| {
                shared_path(path).is_some_and(|shared| providers.contains(&shared))
            });
            let waiter = row.expected_waiter_keys.iter().any(|key| {
                key.strip_prefix("bash:path:").and_then(shared_path).is_some_and(|shared| providers.contains(&shared))
            });
            if dependency || waiter {
                dirty.insert(current);
            }
        }
        let parsed_count = edits.len();
        drop(old_paths);
        let mut previous = previous.into_iter().peekable();
        for &path in &new_paths {
            while previous.peek().is_some_and(|row| row.rel_path.as_str() < path) {
                previous.next();
            }
            rows.push(previous.next_if(|row| row.rel_path == path)
                .unwrap_or_else(|| HydratedPartitionFile::pending(path.to_owned(), PartitionKind::Bash)));
        }
        drop(previous);

        let mut resolved = BTreeSet::new();
        loop {
            let wave: BTreeSet<_> = dirty.difference(&resolved).copied().collect();
            for &index in &wave {
                let row = &mut rows[index];
                let parsed = edits.remove(&index);
                let (ext, payload_len, _parsed_guard) = if let Some((bytes, _hold)) = parsed.as_ref() {
                    let (ext, decode) = decode_bash_parsed_admitted(
                        bytes, usize::MAX, limits.max_total_hydrated_bytes.max(bytes.len()), &mut 0, gov, true,
                    )?;
                    (ext, bytes.len(), decode)
                } else {
                    let parsed_bytes = row.parsed_payload_admitted(limits, gov)?;
                    let (ext, decode) = decode_bash_parsed_admitted(
                        &parsed_bytes,
                        limits.max_blob_bytes,
                        limits.max_total_hydrated_bytes.max(parsed_bytes.len()),
                        &mut 0,
                        gov,
                        false,
                    )?;
                    (ext, parsed_bytes.len(), decode)
                };
                let _query = admit_bash_resolution(&ext, &exports, payload_len, gov)?;

                let result = resolve_bash_file(
                    &ext, |path| exports.get(path).map(BashExport::view), &cycles, Some(gov),
                )?;
                if parsed.is_some() && is_file_approx_or_tainted(&ext, result.file_summary.as_ref()) {
                    approximate.insert(new_shared(index));
                }
                *row = encode_cache_row_admitted(&ext.rel_path, &ext, &result, gov)?.into_hydrated(gov)?;
            }
            resolved.extend(wave);
            let next = cached_explicit_dependencies(&new_paths,
                rows.iter().enumerate().map(|(i, row)| (i, &row.expected_file_deps)), gov)?;
            for &provider in &providers {
                if let Some(id) = names.shared_to_new(provider) {
                    dirty.extend(next.explicit_reverse_deps(id).iter().map(|dep| dep.0 as usize));
                }
            }
            let seeds: Vec<_> = cycle_changes.union(&approximate).copied().collect();
            dirty.extend(seeds.iter().filter_map(|&seed| to_new(seed)));
            if !seeds.is_empty() {
                let expanded = DependencyStore::expand_transitive_dependents_union(
                    &old_deps, &next, &names, &seeds, &surviving, names.shared_count(),
                ).map_err(cache_reconcile_error)?;
                dirty.extend(expanded.iter().filter_map(|&id| to_new(id)));
            }
            if dirty.is_subset(&resolved) {
                break;
            }
        }
        Ok((parsed_count, resolved.len()))
    }

    impl LanguagePartitionDriver for BashPartitionDriver {
        fn kind(&self) -> PartitionKind { PartitionKind::Bash }

        fn extract_batch(
            &mut self, batch: &SourceBatch<'_>, sink: &mut CompactGraphSink,
            gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            if !is_bash_source_admitted(&batch.entry.rel_path, batch.bytes()) {
                return Ok(());
            }
            let mut scratch = batch.rust_scratch(gov)?;
            let ext = self.parse(batch, &mut scratch)?;
            let summary = declaration_file(&ext.rel_path, &ext.module_name, &ext.body_fp);
            let file = sink.emit_file(&summary, gov).map_err(compact_error)?;
            crate::partition_driver::visit_keyed_declarations(
                &ext.rel_path, &ext.symbols, |symbol| &symbol.key, gov,
                |key, symbol, gov| {
                    let fingerprint = symbol.and_then(|symbol| symbol.fingerprint.as_ref())
                        .map(|value| value.as_storage_string());
                    let fields = bash_node_fields(&ext, key, symbol, fingerprint.as_deref());
                    sink.emit_node_fields(file, key, fields, gov).map_err(compact_error)
                },
            )?;
            insert_bash_export(&mut self.exports, ext, gov)?;
            Ok(())
        }

        fn resolve_partition(
            &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink,
            deps: &mut DependencySink, gov: &mut ResourceGovernor,
            mut cache_rows: Option<CacheRowVisitor<'_>>,
        ) -> Result<(), PublishError> {
            let exports = std::mem::take(&mut self.exports);
            let _cycle = if gov.uses_exact_vec_layouts() { None } else { Some(admit_bash_cycles(&exports, gov)?) };
            let cycles = compute_bash_cycle_rows(&exports, BashExport::view, Some(gov))?;
            let kind = self.kind();
            batches.process(kind, gov, |batch, gov| {
                if !is_bash_source_admitted(&batch.entry.rel_path, batch.bytes()) {
                    return Ok(());
                }
                let mut scratch = batch.rust_scratch(gov)?;
                let ext = self.parse(batch, &mut scratch)?;
                let _resolution = admit_bash_resolution(&ext, &exports, batch.bytes().len(), gov)?;

                let resolved = resolve_bash_file(&ext,
                    |path| exports.get(path).map(BashExport::view), &cycles, Some(gov))?;
                let summary = resolved.file_summary.as_ref().expect("Bash resolution has a file summary");
                sink.update_file(summary, gov).map_err(compact_error)?;
                for edge in resolved.edges.iter() {
                    sink.emit_partition_edge(edge, gov).map_err(compact_error)?;
                }
                for unresolved in resolved.unresolved.iter() {
                    sink.emit_unresolved(unresolved, gov).map_err(compact_error)?;
                }
                deps.emit(sink, kind, &ext.rel_path, resolved.deps.keys().map(String::as_str),
                    resolved.waiters.keys().map(String::as_str), false, gov)?;
                if let Some(capture) = cache_rows.as_deref_mut() {
                    let row = encode_cache_row_admitted(&ext.rel_path, &ext, &resolved, gov);
                    if !crate::ir_cache::deliver_cache_row(capture, row)? {
                        cache_rows = None;
                    }
                }
                Ok(())
            })
        }
    }
}

pub(crate) fn emit_cached_bash(
    rows: &[HydratedPartitionFile],
    limits: priornoesis_storage::IrCacheLimits,
    sink: &mut crate::compact_ir::CompactGraphSink,
    mut relationships: Option<&mut crate::partition_driver::DependencySink>,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<(), crate::ir_cache::CompactCacheLoadError> {
    use crate::partition_driver::compact_error;
    use crate::workspace_ir::PartitionKind;

    let mut decoded = 0;
    for row in rows {
        if let Some(deps) = relationships.as_deref_mut() {
            let (resolved, _resolved_guard) = {
                let resolved_bytes = row.resolved_payload_admitted(limits, gov)?;
                decode_bash_resolved_admitted(
                    &resolved_bytes, limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut decoded, gov,
                )?
            };
            for edge in resolved.edges.iter() {
                sink.emit_partition_edge(edge, gov).map_err(compact_error)?;
            }
            for reference in &resolved.unresolved {
                sink.emit_unresolved(reference, gov).map_err(compact_error)?;
            }
            deps.emit(sink, PartitionKind::Bash, &row.rel_path,
                resolved.deps.iter().map(String::as_str),
                resolved.waiters.iter().map(String::as_str), false, gov)?;
        } else {
            let ((_, resolved), _file_guard) =
                decode_verified_bash_file_admitted(row, limits, &mut decoded, gov)?;
            let summary = resolved.file_summary.as_ref().expect("validated Bash summary");
            let file = sink.emit_file(summary, gov).map_err(compact_error)?;
            for (key, node) in &resolved.nodes {
                sink.emit_node_fields(file, key, node.compact_fields(), gov).map_err(compact_error)?;
            }
        }
    }
    Ok(())
}

pub(crate) use compact_driver::{resolve_cached_bash_edits, BashPartitionDriver};

#[cfg(all(test, feature = "compact-test-support"))]
#[test]
fn s3c_bash_streaming_projection() {

    let root = tempfile::tempdir().unwrap();
    let scripts = [
        ("consumer.bash", "source \"$(dirname \"${BASH_SOURCE[0]}\")/provider.bash\"\nserved\n"),
        ("provider.bash", "served() { echo ready; }\n"),
        ("cycle_a.bash", "source \"$(dirname \"${BASH_SOURCE[0]}\")/cycle_b.bash\"\n"),
        ("cycle_b.bash", "source \"$(dirname \"${BASH_SOURCE[0]}\")/cycle_a.bash\"\n"),
    ];
    let sources = scripts.into_iter().map(|(p, b)| (p.to_owned(), b.as_bytes().to_vec())).collect();
    for (path, bytes) in &sources {
        std::fs::write(root.path().join(path), bytes).unwrap();
    }
    let legacy = crate::workspace_ir::WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &sources, &BTreeMap::new(),
    ).unwrap();
    crate::bash_lang::reset_bash_thread_parse_stats();
    let opts = crate::scanner::ScanOptions::default();
    let scan = crate::scanner::scan_workspace_inventory_with_options(root.path(), &Default::default(), opts).unwrap();
    let mut governor = crate::resource::ResourceGovernor::new(crate::resource::ResourceBudgetConfig::default());
    let compact = crate::workspace_ir::WorkspaceGraphBuilder::build_compact_for_publish(
        root.path(), &scan, opts.enabled_langs_mask, &mut governor,
    ).unwrap();
    assert_eq!(crate::bash_lang::bash_thread_parse_stats().file_parse_calls, 8);
    assert_eq!(&compact.to_legacy_graph_ir_for_test().unwrap(), legacy.graph());
    drop(compact);
    assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);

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

#[cfg(all(test, feature = "compact-test-support"))]
mod s4_hydration_decode_tests {
    use super::*;
    use crate::ir_cache::decode_admission_controls::{covered_and_denied, rows};

    #[test]
    fn s4_hydration_bash_decode_admission_covers_parsed_and_resolved_heavy_rows() {
        let limits = priornoesis_storage::IrCacheLimits::default();
        for (calls, decls) in [(0usize, 0usize), (25, 0), (40, 30), (3_500, 0), (7_000, 0), (0, 2_000), (3_500, 2_000)] {
            let body: String = (0..calls).map(|i| format!("  missing_target_{i:05} \"$arg{}\"\n", i % 7)).collect();
            let defs: String = (0..decls).map(|i| format!("declared_{i:05}() {{\n  echo {i}\n}}\n")).collect();
            let mut srcs = BTreeMap::new();
            srcs.insert("scripts/heavy.sh".to_string(), format!("#!/bin/bash\n{defs}heavy_entry() {{\n{body}}}\n").into_bytes());
            srcs.insert("scripts/tiny.sh".to_string(), b"#!/bin/bash\ntiny_value() {\n  echo 1\n}\n".to_vec());
            let rows = rows(BashGraphBuilder::build_from_sources(&srcs).export_cache_entries().unwrap());
            for row in &rows {
                let label = format!("bash calls={calls} decls={decls} {}", row.rel_path);
                covered_and_denied(&format!("{label} parsed"), |gov| {
                    decode_bash_parsed_admitted(&row.parsed_payload, limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut 0, gov, false)
                });
                covered_and_denied(&format!("{label} resolved"), |gov| {
                    decode_bash_resolved_admitted(&row.resolved_payload, limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut 0, gov)
                });
                covered_and_denied(&format!("{label} file"), |gov| {
                    decode_verified_bash_file_admitted(row, limits, &mut 0, gov)
                });
                let source = crate::ir_cache::decode_admission_controls::covered(&format!("{label} edit source"), None, |gov| {
                    decode_bash_parsed_admitted(&row.parsed_payload, usize::MAX, usize::MAX, &mut 0, gov, true)
                }).unwrap();
                let denied = crate::ir_cache::decode_admission_controls::covered(&format!("{label} edit source tight"), Some(source.peak_transient - 1), |gov| {
                    decode_bash_parsed_admitted(&row.parsed_payload, usize::MAX, usize::MAX, &mut 0, gov, true)
                });
                assert!(matches!(denied, Err(crate::ir_cache::CompactCacheLoadError::Resource(ResourceBudgetError::WorkingBudgetExceeded { .. }))),
                    "{label}: source decode denial is a genuine budget failure, got {denied:?}");
                if calls == 3_500 && decls == 2_000 && row.rel_path.ends_with("heavy.sh") {
                    eprintln!("BASH sizes parsed={} resolved={}", row.parsed_payload.len(), row.resolved_payload.len());
                }
            }
        }
    }
}
