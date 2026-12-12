//! Bounded Phase 2B.5-C: C Graph IR builder, bounded relative include resolution,
//! source-order translation-unit evaluation, effective linkage, function type compatibility,
//! conservative invalidation, and lossless CIRV v1 rkyv cache codec.

use std::collections::{BTreeMap, BTreeSet};

use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};

use crate::c_lang::{
    extract_c_file_with_parser, new_c_parser, recompute_c_provider_fp, recompute_c_resolution_fp,
    CCallArg, CCallKind, CCallSite, CFileExtraction, CFuncDeclInfo, CFuncDefInfo, CIncludeKind,
    CParseStatus, CSigStatus, CSimpleBaseType, CSimpleType, CStorageSpec, CSymbol, CTopLevelItem,
};
use crate::cc_preproc::{
    is_c_candidate_path, is_c_header_path, is_c_source_admitted, normalize_cc_rel_path,
    C_ADMISSION_RULE_VER,
};
use crate::ir::{
    verify_p1_ir_01_postcondition, EdgeProvenance, EdgeProvenanceKind, FileInvalidationRecord,
    FileIrSummary, GraphIr, IncrementalUpdateReport, InvalidationReason, IrEdge,
    IrIdentityStability, IrInvariantError, IrNode, IrResolutionCompleteness, NodeIdentityKind,
    ReverseDependencyIndex, UnresolvedRefKind, UnresolvedRefReason, UnresolvedReference,
};
use crate::ir_cache::{
    decode_rkyv, encode_rkyv, ExportedPartitionFile, HydratedPartitionFile, IrCacheError,
};
use crate::partition_driver::ResolverOutputAdmission;
use crate::resource::ResourceBudgetError;
use crate::{Confidence, FileCapability, RelationKind};

const C_IR_CACHE_MAGIC: &[u8; 8] = b"CIRV\0\0\0\0";
const C_IR_CACHE_FORMAT_VER: u32 = 3;
const C_IR_CACHE_HEADER_LEN: usize = 12;

fn c_module_canonical_key(rel_path: &str) -> String {
    format!("{rel_path}::<module>#module")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EffectiveLinkage {
    Internal,
    StaticInline,
    External,
    UnsupportedInline,
    UnsupportedOrConflicting,
    UncertainTainted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TuFuncState {
    effective_linkage: EffectiveLinkage,
    sig: CSigStatus,
    in_tu_def: Option<(String, String, bool, bool)>, // (file, ck, is_durable, clean)
}

#[derive(Debug, Clone)]
struct CapturedCallContext {
    tu_tainted: bool,
    only_missing_include_taint: bool,
    non_guard_macros: BTreeSet<String>,
    active_guard_macros: BTreeSet<String>,
    ordinary_shadows: BTreeSet<String>,
    decl_table: BTreeMap<String, TuFuncState>,
}

#[derive(Debug, Clone)]
struct GlobalDefCandidate {
    file: String,
    canonical_key: String,
    effective_linkage: EffectiveLinkage,
    sig: CSigStatus,
    is_durable: bool,
    has_parse_error: bool,
    is_conditional: bool,
    provider_tu_complete: bool,
    from_included_header: bool,
}

impl GlobalDefCandidate {
    fn is_positively_eligible(&self) -> bool {
        !self.from_included_header
            && self.effective_linkage == EffectiveLinkage::External
            && self.provider_tu_complete
            && self.is_durable
            && !self.has_parse_error
            && !self.is_conditional
            && matches!(self.sig, CSigStatus::Supported { is_variadic: false, .. })
    }
}

#[derive(Debug, Clone)]
struct IncluderHeaderObservation {
    includer_root_tu: String,
    entry_tainted: bool,
    exit_tainted: bool,
    suppressed_or_skipped: bool,
    prior_non_guard_macros_nonempty: bool,
    prior_decl_names: BTreeSet<String>,
    prior_shadow_names: BTreeSet<String>,
    observed_func_contexts: Vec<Option<CapturedCallContext>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct PerFileResolution {
    nodes: BTreeMap<String, IrNode>,
    edges: Vec<IrEdge>,
    unresolved: Vec<UnresolvedReference>,
    file_summary: Option<FileIrSummary>,
    deps: BTreeSet<String>,
    waiters: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct CGraphBuilder {
    raw_sources: BTreeMap<String, Vec<u8>>,
    extractions: BTreeMap<String, CFileExtraction>,
    known_rejected_headers: BTreeSet<String>,
    per_file: BTreeMap<String, PerFileResolution>,
    graph: GraphIr,
    rdeps: ReverseDependencyIndex,
}

impl CGraphBuilder {
    pub fn build_from_sources(sources: &BTreeMap<String, Vec<u8>>) -> Self {
        Self::build_from_sources_with_rejected_headers(sources, &BTreeSet::new())
    }

    pub(crate) fn build_from_sources_with_rejected_headers(
        sources: &BTreeMap<String, Vec<u8>>,
        extra_rejected_headers: &BTreeSet<String>,
    ) -> Self {
        let mut raw_sources = BTreeMap::new();
        let mut extractions = BTreeMap::new();
        let mut known_rejected_headers = BTreeSet::new();
        let mut parser = new_c_parser();
        for (raw_rel, bytes) in sources {
            let rel = normalize_cc_rel_path(raw_rel);
            if !is_c_source_admitted(&rel, bytes) {
                if is_c_header_path(&rel) {
                    known_rejected_headers.insert(rel);
                }
                continue;
            }
            let ext = extract_c_file_with_parser(parser.as_mut(), &rel, bytes);
            raw_sources.insert(rel.clone(), bytes.clone());
            extractions.insert(rel, ext);
        }
        for raw_rej in extra_rejected_headers {
            let rel = normalize_cc_rel_path(raw_rej);
            if is_c_header_path(&rel) && !extractions.contains_key(&rel) {
                known_rejected_headers.insert(rel);
            }
        }
        let mut builder = Self {
            raw_sources,
            extractions,
            known_rejected_headers,
            per_file: BTreeMap::new(),
            graph: GraphIr::default(),
            rdeps: ReverseDependencyIndex::default(),
        };
        builder.resolve_all_files();
        builder.rebuild_graph_ir();
        builder
    }

    pub(crate) fn known_rejected_headers(&self) -> &BTreeSet<String> {
        &self.known_rejected_headers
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
        self.apply_changes_with_rejected_headers(
            updated_sources,
            removed_sources,
            None,
            |_, _| Ok(()),
        )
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
        self.apply_changes_with_rejected_headers(
            updated_sources,
            removed_sources,
            None,
            check_fn,
        )
    }

    pub(crate) fn apply_changes_with_rejected_headers<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        next_rejected_headers: Option<&BTreeSet<String>>,
        check_fn: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        let mut staged = self.clone();
        let mut reparsed_files = BTreeSet::new();
        let mut reresolved_files = BTreeSet::new();
        let mut removed_files = BTreeSet::new();
        let mut invalidation_map: BTreeMap<String, BTreeSet<InvalidationReason>> = BTreeMap::new();
        let mut need_full_reresolve = false;
        let mut parse_call_count: u64 = 0;
        let mut parser = new_c_parser();

        for raw_rem in removed_sources {
            let rel = normalize_cc_rel_path(raw_rem);
            if staged.extractions.remove(&rel).is_some() {
                staged.raw_sources.remove(&rel);
                staged.per_file.remove(&rel);
                removed_files.insert(rel.clone());
                need_full_reresolve = true;
                invalidation_map
                    .entry(rel.clone())
                    .or_default()
                    .insert(InvalidationReason::FileDeleted);
            }
            if staged.known_rejected_headers.remove(&rel) {
                need_full_reresolve = true;
            }
        }

        for (raw_upd, bytes) in updated_sources {
            let rel = normalize_cc_rel_path(raw_upd);
            let admitted = is_c_source_admitted(&rel, bytes);
            if !admitted {
                if is_c_header_path(&rel) && staged.known_rejected_headers.insert(rel.clone()) {
                    need_full_reresolve = true;
                }
                if staged.extractions.remove(&rel).is_some() {
                    staged.raw_sources.remove(&rel);
                    staged.per_file.remove(&rel);
                    removed_files.insert(rel.clone());
                    need_full_reresolve = true;
                    invalidation_map
                        .entry(rel)
                        .or_default()
                        .insert(InvalidationReason::FileDeleted);
                }
                continue;
            }

            if staged.known_rejected_headers.remove(&rel) {
                need_full_reresolve = true;
            }

            let new_body_fp = blake3::hash(bytes).to_hex().to_string();
            let unchanged = staged
                .raw_sources
                .get(&rel)
                .is_some_and(|prev| prev == bytes)
                || staged
                    .extractions
                    .get(&rel)
                    .is_some_and(|e| e.body_fp == new_body_fp);
            if unchanged {
                continue;
            }

            let old_prov_fp = staged.extractions.get(&rel).map(|e| e.provider_fp.clone());
            parse_call_count += 1;
            let new_ext = extract_c_file_with_parser(parser.as_mut(), &rel, bytes);
            let is_new = old_prov_fp.is_none();
            let prov_changed = old_prov_fp.as_deref() != Some(new_ext.provider_fp.as_str());
            let is_header = new_ext.is_header;

            staged.raw_sources.insert(rel.clone(), bytes.clone());
            staged.extractions.insert(rel.clone(), new_ext);
            reparsed_files.insert(rel.clone());
            reresolved_files.insert(rel.clone());
            if is_new
                || prov_changed
                || is_header
                || self.rdeps.reverse_deps.contains_key(&rel)
            {
                need_full_reresolve = true;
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

        if let Some(next_rej) = next_rejected_headers {
            let mut normalized_next = BTreeSet::new();
            for raw_r in next_rej {
                let r = normalize_cc_rel_path(raw_r);
                if is_c_header_path(&r) && !staged.extractions.contains_key(&r) {
                    normalized_next.insert(r);
                }
            }
            if staged.known_rejected_headers != normalized_next {
                staged.known_rejected_headers = normalized_next;
                need_full_reresolve = true;
            }
        }

        if need_full_reresolve {
            for f in staged.extractions.keys() {
                if reresolved_files.insert(f.clone()) {
                    invalidation_map
                        .entry(f.clone())
                        .or_default()
                        .insert(InvalidationReason::TransitiveReverseDependent);
                }
            }
            staged.resolve_all_files();
        } else if !reresolved_files.is_empty() {
            staged.resolve_selected_c_files(&reresolved_files);
        }

        staged.rebuild_graph_ir();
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
            .map(|(file, reasons)| FileInvalidationRecord {
                file,
                reasons: reasons.into_iter().collect(),
            })
            .collect();

        let parsed_file_count = reparsed_files.len() as u64;
        let resolved_file_count = reresolved_files.len() as u64;
        let report = IncrementalUpdateReport {
            reparsed_files,
            reresolved_files,
            removed_files,
            unchanged_reused_files,
            invalidations,
            conservative_fallback_triggered: need_full_reresolve,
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
            &BTreeSet::new(),
            &surviving_files,
            &report,
        )?;
        check_fn(&staged.graph, &report)?;
        *self = staged;
        Ok(report)
    }

    fn resolve_all_files(&mut self) {
        let all_files: BTreeSet<String> = self.extractions.keys().cloned().collect();
        self.resolve_selected_c_files(&all_files);
    }

    fn resolve_selected_c_files(&mut self, target_files: &BTreeSet<String>) {
        // Build suffix index of all admitted headers for D-CC-4 (P1) ambiguity detection.
        let admitted_headers: BTreeSet<String> = self
            .extractions
            .iter()
            .filter(|(_, e)| e.is_header && e.is_admitted)
            .map(|(k, _)| k.clone())
            .collect();

        let mut global_candidates: BTreeMap<String, Vec<GlobalDefCandidate>> = BTreeMap::new();
        let mut tu_contexts: BTreeMap<String, Vec<CapturedCallContext>> = BTreeMap::new();
        let mut tu_file_outcomes: BTreeMap<String, TuFileEvalOutcome> = BTreeMap::new();
        let mut header_observations: BTreeMap<String, Vec<IncluderHeaderObservation>> =
            BTreeMap::new();

        // Pass 1: Evaluate every admitted file's TU in source order, record header observations,
        // and populate GlobalCandidateRegistry without filtering unsupported definitions.
        for (file, ext) in &self.extractions {
            let mut eval = evaluate_tu_for_file(
                file,
                ext,
                &self.extractions,
                &admitted_headers,
                &self.known_rejected_headers,
                if ext.is_header {
                    None
                } else {
                    Some(&mut header_observations)
                },
                true,
                true,
                &mut None,
            ).expect("compatibility TU has no budget admission");
            for (func_name, cand) in eval.global_candidates.drain(..) {
                global_candidates.entry(func_name).or_default().push(cand);
            }
            tu_contexts.insert(file.clone(), std::mem::take(&mut eval.captured_contexts));
            tu_file_outcomes.insert(file.clone(), eval);
        }

        // Pass 2: Resolve call sites & build PerFileResolution for `target_files`.
        for file in target_files {
            let Some(ext) = self.extractions.get(file) else {
                continue;
            };
            let eval = tu_file_outcomes
                .get(file)
                .expect("evaluated TU outcome must exist");
            let contexts = tu_contexts
                .get(file)
                .expect("captured contexts must exist");
            let obs_for_header = if ext.is_header {
                header_observations.get(file).map(Vec::as_slice)
            } else {
                None
            };
            let res = resolve_single_c_file(
                ext,
                eval,
                contexts,
                &global_candidates,
                obs_for_header,
                true,
                None,
            ).expect("compatibility resolver has no budget admission");
            self.per_file.insert(file.clone(), res);
        }
    }

    fn rebuild_graph_ir(&mut self) {
        let mut next = GraphIr::default();
        self.rdeps = ReverseDependencyIndex::default();

        for (file, res) in &self.per_file {
            if let Some(summary) = &res.file_summary {
                next.files.insert(file.clone(), summary.clone());
            }
            for (k, node) in &res.nodes {
                next.nodes.insert(k.clone(), std::sync::Arc::new(node.clone()));
            }
            for e in &res.edges {
                next.edges.insert(std::sync::Arc::new(e.clone()));
            }
            for u in &res.unresolved {
                next.unresolved_references.insert(std::sync::Arc::new(u.clone()));
            }
            if !res.deps.is_empty() {
                self.rdeps
                    .forward_deps
                    .insert(file.clone(), res.deps.clone());
                next.dependencies
                    .forward_deps
                    .insert(file.clone(), res.deps.clone());
            }
            for w in &res.waiters {
                self.rdeps
                    .unresolved_module_waiters
                    .entry(w.clone())
                    .or_default()
                    .insert(file.clone());
                next.dependencies
                    .unresolved_module_waiters
                    .entry(w.clone())
                    .or_default()
                    .insert(file.clone());
            }
        }
        self.rdeps.rebuild_from_forward();
        next.dependencies.rebuild_from_forward();
        self.graph = next;
    }

    pub(crate) fn export_cache_entries(&self) -> Result<Vec<ExportedPartitionFile>, IrCacheError> {
        let mut out = Vec::with_capacity(self.extractions.len());
        for (rel_path, ext) in &self.extractions {
            let res = self.per_file.get(rel_path).ok_or_else(|| {
                IrCacheError::Integrity(format!("missing PerFileResolution for '{rel_path}'"))
            })?;
            let summary = res.file_summary.as_ref().ok_or_else(|| {
                IrCacheError::Integrity(format!("missing FileIrSummary for '{rel_path}'"))
            })?;
            let parsed_payload = encode_c_parsed_v2(ext)?;
            let resolved_payload = encode_c_resolved_v2(res, &self.known_rejected_headers)?;
            out.push(ExportedPartitionFile {
                rel_path: rel_path.clone(),
                partition: "c",
                content_blake3: summary.content_blake3.clone(),
                body_fp: ext.body_fp.clone(),
                file_resolution_fp: ext.provider_fp.clone(),
                resolution_fp: ext.resolution_fp.clone(),
                resolution_completeness: match summary.resolution_completeness {
                    IrResolutionCompleteness::Complete => "complete",
                    IrResolutionCompleteness::ConservativeApproximate => "conservative_approximate",
                },
                parse_status: summary.capability.parse_status.clone(),
                parse_error_count: summary.parse_error_count,
                has_wildcard_import: summary.has_wildcard_import,
                parsed_payload,
                resolved_payload,
                forward_file_deps: res.deps.iter().cloned().collect(),
                unresolved_waiter_keys: res.waiters.iter().cloned().collect(),
            });
        }
        Ok(out)
    }

    pub(crate) fn from_hydrated_entries(
        entries: &[&HydratedPartitionFile],
        max_blob_bytes: usize,
        max_total_bytes: usize,
        decoded_acc: &mut usize,
    ) -> Result<Self, IrCacheError> {
        let mut extractions = BTreeMap::new();
        let mut per_file = BTreeMap::new();

        // Validate CIRV framing consistency across the entire C partition before any rkyv decode.
        let mut seen_ver: Option<u32> = None;
        for entry in entries {
            if entry.partition != "c" {
                return Err(IrCacheError::IncompatiblePartition(format!(
                    "expected partition 'c', got '{}'",
                    entry.partition
                )));
            }
            if !is_c_candidate_path(&entry.rel_path) {
                return Err(IrCacheError::IncompatiblePartition(format!(
                    "non-C path '{}' in C cache partition",
                    entry.rel_path
                )));
            }
            let (p_ver, _) = inspect_c_header(&entry.parsed_payload)?;
            let (r_ver, _) = inspect_c_header(&entry.resolved_payload)?;
            if p_ver != r_ver {
                return Err(IrCacheError::Codec(format!(
                    "mixed CIRV framing between parsed ({p_ver}) and resolved ({r_ver}) for '{}'",
                    entry.rel_path
                )));
            }
            if let Some(prev_ver) = seen_ver {
                if prev_ver != p_ver {
                    return Err(IrCacheError::Codec(format!(
                        "mixed CIRV framing across C partition entries ({prev_ver} vs {p_ver})"
                    )));
                }
            } else {
                seen_ver = Some(p_ver);
            }
        }
        if let Some(ver) = seen_ver {
            if ver != C_IR_CACHE_FORMAT_VER {
                return Err(IrCacheError::IncompatiblePartition(format!(
                    "C cache payload version {ver} != expected {C_IR_CACHE_FORMAT_VER}"
                )));
            }
        }

        let mut expected_rejected_headers: Option<BTreeSet<String>> = None;

        for entry in entries {
            let ext = decode_c_parsed_v2(
                &entry.parsed_payload,
                max_blob_bytes,
                max_total_bytes,
                decoded_acc,
            )?;
            if ext.rel_path != entry.rel_path
                || ext.admission_rule_ver != C_ADMISSION_RULE_VER
                || !ext.is_admitted
                || ext.is_header != is_c_header_path(&entry.rel_path)
            {
                return Err(IrCacheError::IncompatiblePartition(format!(
                    "invalid or incompatible C admission metadata for '{}'",
                    entry.rel_path
                )));
            }
            if ext.body_fp != entry.content_blake3
                || ext.body_fp != entry.body_fp
                || recompute_c_provider_fp(&ext) != entry.file_resolution_fp
                || recompute_c_resolution_fp(&ext) != entry.resolution_fp
            {
                return Err(IrCacheError::IncompatiblePartition(format!(
                    "stale or mismatched C cache metadata for '{}'",
                    entry.rel_path
                )));
            }

            let (res, entry_rejected) = decode_c_resolved_v2(
                &entry.resolved_payload,
                max_blob_bytes,
                max_total_bytes,
                decoded_acc,
            )?;
            let entry_rej_set: BTreeSet<String> = entry_rejected.into_iter().collect();
            if let Some(prev_rej) = &expected_rejected_headers {
                if prev_rej != &entry_rej_set {
                    return Err(IrCacheError::Integrity(format!(
                        "mismatched rejected-header inventory in hydrated C entry '{}'",
                        entry.rel_path
                    )));
                }
            } else {
                expected_rejected_headers = Some(entry_rej_set);
            }
            let summary = res.file_summary.as_ref().ok_or_else(|| {
                IrCacheError::Integrity(format!(
                    "missing FileIrSummary in hydrated C entry '{}'",
                    entry.rel_path
                ))
            })?;
            if summary.rel_path != entry.rel_path
                || summary.content_blake3 != entry.content_blake3
                || summary.body_fp != ext.body_fp
                || summary.resolution_fp != ext.resolution_fp
            {
                return Err(IrCacheError::Integrity(format!(
                    "summary mismatch during C hydration for '{}'",
                    entry.rel_path
                )));
            }
            if res.deps != entry.expected_file_deps || res.waiters != entry.expected_waiter_keys {
                return Err(IrCacheError::Integrity(format!(
                    "dependency/waiter mismatch during C hydration for '{}'",
                    entry.rel_path
                )));
            }
            extractions.insert(entry.rel_path.clone(), ext);
            per_file.insert(entry.rel_path.clone(), res);
        }

        let mut builder = Self {
            raw_sources: BTreeMap::new(),
            extractions,
            known_rejected_headers: expected_rejected_headers.unwrap_or_default(),
            per_file,
            graph: GraphIr::default(),
            rdeps: ReverseDependencyIndex::default(),
        };
        builder.rebuild_graph_ir();
        builder.graph.validate_invariants()?;
        Ok(builder)
    }

    #[cfg(test)]
    pub(crate) fn decode_c_parsed_dto_for_test(bytes: &[u8]) -> CFileExtractDto {
        let body = validate_c_header(bytes).unwrap();
        let mut acc = 0usize;
        decode_rkyv(body, usize::MAX, usize::MAX, &mut acc).unwrap()
    }

    #[cfg(test)]
    pub(crate) fn encode_c_parsed_dto_for_test(dto: &CFileExtractDto) -> Vec<u8> {
        let body = encode_rkyv(dto).unwrap();
        let mut out = Vec::with_capacity(C_IR_CACHE_HEADER_LEN + body.len());
        out.extend_from_slice(C_IR_CACHE_MAGIC);
        out.extend_from_slice(&C_IR_CACHE_FORMAT_VER.to_le_bytes());
        out.extend_from_slice(&body);
        out
    }
}

#[derive(Debug, Clone)]
enum IncludeResolve {
    Resolved(String),
    RejectedHeader(String),
    Ambiguous(Vec<String>),
    NonRelativeSearchPath(String),
    NonRelativeRejectedSearchPath(String),
    Missing(String),
}

fn resolve_quoted_include(
    _from_file: &str,
    raw: &str,
    resolved_rel: Option<&str>,
    admitted_headers: &BTreeSet<String>,
    known_rejected_headers: &BTreeSet<String>,
) -> IncludeResolve {
    let norm_raw = normalize_cc_rel_path(raw);
    let suffix = format!("/{norm_raw}");
    let mut suffix_matches: Vec<String> = admitted_headers
        .iter()
        .chain(known_rejected_headers.iter())
        .filter(|h| h.as_str() == norm_raw || h.ends_with(&suffix))
        .cloned()
        .collect();
    suffix_matches.sort();
    suffix_matches.dedup();

    if let Some(rt) = resolved_rel {
        if admitted_headers.contains(rt) || known_rejected_headers.contains(rt) {
            let competing: Vec<String> = suffix_matches
                .iter()
                .filter(|h| h.as_str() != rt)
                .cloned()
                .collect();
            if !competing.is_empty() {
                let mut cands = vec![rt.to_string()];
                cands.extend(competing);
                cands.sort();
                cands.dedup();
                return IncludeResolve::Ambiguous(cands);
            }
            if known_rejected_headers.contains(rt) {
                return IncludeResolve::RejectedHeader(rt.to_string());
            }
            return IncludeResolve::Resolved(rt.to_string());
        }
    }

    if suffix_matches.len() > 1 {
        IncludeResolve::Ambiguous(suffix_matches)
    } else if suffix_matches.len() == 1 {
        let cand = suffix_matches[0].clone();
        if known_rejected_headers.contains(&cand) {
            IncludeResolve::NonRelativeRejectedSearchPath(cand)
        } else {
            IncludeResolve::NonRelativeSearchPath(cand)
        }
    } else {
        IncludeResolve::Missing(resolved_rel.unwrap_or(&norm_raw).to_string())
    }
}

struct TuFileEvalOutcome {
    import_edges: Vec<IrEdge>,
    import_unresolved: Vec<UnresolvedReference>,
    deps: BTreeSet<String>,
    waiters: BTreeSet<String>,
    captured_contexts: Vec<CapturedCallContext>,
    global_candidates: Vec<(String, GlobalDefCandidate)>,
    final_tu_tainted: bool,
}

struct TuWalkState<'a> {
    root_file: &'a str,
    root_is_header: bool,
    root_ext: &'a CFileExtraction,
    extractions: &'a BTreeMap<String, CFileExtraction>,
    admitted_headers: &'a BTreeSet<String>,
    known_rejected_headers: &'a BTreeSet<String>,
    tu_tainted: bool,
    only_missing_include_taint: bool,
    active_stack: Vec<String>,
    active_header_obs_stack: Vec<(String, usize)>,
    pragma_once_included: BTreeSet<String>,
    guard_owners: BTreeMap<String, String>,
    non_guard_macros: BTreeSet<String>,
    undef_macros: BTreeSet<String>,
    ordinary_shadows: BTreeSet<String>,
    decl_table: BTreeMap<String, TuFuncState>,
}

fn file_collides_with_guard(ext: &CFileExtraction, guard: &str) -> bool {
    ext.has_unsupported_lexing
        || ext
            .referenced_idents
            .binary_search_by(|s| s.as_str().cmp(guard))
            .is_ok()
}

impl<'a> TuWalkState<'a> {
    fn mark_non_include_taint(&mut self) {
        self.tu_tainted = true;
        self.only_missing_include_taint = false;
    }

    fn mark_missing_include_taint(&mut self) {
        if !self.tu_tainted {
            self.tu_tainted = true;
            self.only_missing_include_taint = true;
        }
    }
}

fn evaluate_tu_for_file(
    root_file: &str,
    root_ext: &CFileExtraction,
    extractions: &BTreeMap<String, CFileExtraction>,
    admitted_headers: &BTreeSet<String>,
    known_rejected_headers: &BTreeSet<String>,
    mut header_observations: Option<&mut BTreeMap<String, Vec<IncluderHeaderObservation>>>,
    capture_root: bool,
    collect_candidates: bool,
    admission: &mut Option<compact_driver::TuAdmission<'_>>,
) -> Result<TuFileEvalOutcome, ResourceBudgetError> {
    let mut state = TuWalkState {
        root_file,
        root_is_header: root_ext.is_header,
        root_ext,
        extractions,
        admitted_headers,
        known_rejected_headers,
        tu_tainted: root_ext.has_unsupported_lexing || root_ext.has_top_level_parse_error,
        only_missing_include_taint: false,
        active_stack: vec![root_file.to_string()],
        active_header_obs_stack: Vec::new(),
        pragma_once_included: BTreeSet::new(),
        guard_owners: BTreeMap::new(),
        non_guard_macros: BTreeSet::new(),
        undef_macros: BTreeSet::new(),
        ordinary_shadows: BTreeSet::new(),
        decl_table: BTreeMap::new(),
    };

    let mut import_edges = Vec::new();
    let mut import_unresolved = Vec::new();
    let mut deps = BTreeSet::new();
    let mut waiters = BTreeSet::new();
    let mut captured_contexts = vec![
        CapturedCallContext {
            tu_tainted: true,
            only_missing_include_taint: false,
            non_guard_macros: BTreeSet::new(),
            active_guard_macros: BTreeSet::new(),
            ordinary_shadows: BTreeSet::new(),
            decl_table: BTreeMap::new(),
        };
        if capture_root { root_ext.func_defs.len() } else { 0 }
    ];
    let mut global_candidates = Vec::new();

    walk_file_items(
        root_file,
        root_ext,
        true,
        &mut state,
        &mut import_edges,
        &mut import_unresolved,
        &mut deps,
        &mut waiters,
        &mut captured_contexts,
        &mut global_candidates,
        &mut header_observations,
        collect_candidates,
        admission,
    )?;

    // Update provider_tu_complete AND final effective_linkage from decl_table (in case a
    // conflicting declaration appeared after the definition in the same TU).
    let final_complete = !state.tu_tainted;
    for (func_name, cand) in &mut global_candidates {
        cand.provider_tu_complete = final_complete;
        if !cand.from_included_header {
            if let Some(final_decl) = state.decl_table.get(func_name) {
                cand.effective_linkage = final_decl.effective_linkage;
            }
        }
    }

    Ok(TuFileEvalOutcome {
        import_edges,
        import_unresolved,
        deps,
        waiters,
        captured_contexts,
        global_candidates,
        final_tu_tainted: state.tu_tainted,
    })
}

fn mark_active_ancestors_suppressed(
    state: &TuWalkState<'_>,
    header_observations: &mut Option<&mut BTreeMap<String, Vec<IncluderHeaderObservation>>>,
) {
    if let Some(obs_map) = header_observations.as_mut() {
        for (anc_hdr, anc_idx) in &state.active_header_obs_stack {
            if let Some(list) = obs_map.get_mut(anc_hdr) {
                if let Some(obs) = list.get_mut(*anc_idx) {
                    obs.exit_tainted = true;
                    obs.suppressed_or_skipped = true;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn capture_call_context(state: &TuWalkState<'_>) -> CapturedCallContext {
    CapturedCallContext {
        tu_tainted: state.tu_tainted,
        only_missing_include_taint: state.only_missing_include_taint,
        non_guard_macros: state.non_guard_macros.clone(),
        active_guard_macros: state.guard_owners.keys().cloned().collect(),
        ordinary_shadows: state.ordinary_shadows.clone(),
        decl_table: state.decl_table.clone(),
    }
}

fn walk_file_items(
    cur_file: &str,
    cur_ext: &CFileExtraction,
    is_root: bool,
    state: &mut TuWalkState<'_>,
    import_edges: &mut Vec<IrEdge>,
    import_unresolved: &mut Vec<UnresolvedReference>,
    deps: &mut BTreeSet<String>,
    waiters: &mut BTreeSet<String>,
    captured_contexts: &mut [CapturedCallContext],
    global_candidates: &mut Vec<(String, GlobalDefCandidate)>,
    header_observations: &mut Option<&mut BTreeMap<String, Vec<IncluderHeaderObservation>>>,
    collect_candidates: bool,
    admission: &mut Option<compact_driver::TuAdmission<'_>>,
) -> Result<(), ResourceBudgetError> {
    if let Some(admission) = admission {
        admission.admit_file(cur_ext)?;
    }
    if !is_root && (cur_ext.has_unsupported_lexing || cur_ext.has_top_level_parse_error) {
        state.mark_non_include_taint();
    }

    for item in &cur_ext.top_level_items {
        match item {
            CTopLevelItem::Include(inc) => {
                if inc.is_conditional {
                    state.mark_non_include_taint();
                    if is_root {
                        let raw = match &inc.kind {
                            CIncludeKind::Quoted { raw, .. }
                            | CIncludeKind::AngleBracket { raw }
                            | CIncludeKind::MacroGenerated { raw } => raw.clone(),
                        };
                        import_unresolved.push(UnresolvedReference {
                            file: cur_file.to_string(),
                            enclosing_symbol: None,
                            line: inc.line,
                            kind: UnresolvedRefKind::Import,
                            raw_target: raw,
                            reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                        });
                    }
                    continue;
                }
                match &inc.kind {
                    CIncludeKind::Quoted { raw, resolved_rel } => {
                        match resolve_quoted_include(
                            cur_file,
                            raw,
                            resolved_rel.as_deref(),
                            state.admitted_headers,
                            state.known_rejected_headers,
                        ) {
                            IncludeResolve::Resolved(target_hdr) => {
                                if is_root {
                                    deps.insert(target_hdr.clone());
                                    import_edges.push(IrEdge::new(
                                        c_module_canonical_key(cur_file),
                                        c_module_canonical_key(&target_hdr),
                                        RelationKind::ImportsFrom,
                                        EdgeProvenanceKind::RelativeImportModule,
                                        cur_file,
                                        inc.line,
                                        vec![format!("#include \"{raw}\"")],
                                    ));
                                }
                                if state.active_stack.contains(&target_hdr) {
                                    state.mark_non_include_taint();
                                    mark_active_ancestors_suppressed(state, header_observations);
                                    let owner_file = state
                                        .active_stack
                                        .first()
                                        .cloned()
                                        .unwrap_or_else(|| cur_file.to_string());
                                    import_unresolved.push(UnresolvedReference {
                                        file: owner_file,
                                        enclosing_symbol: None,
                                        line: inc.line,
                                        kind: UnresolvedRefKind::Import,
                                        raw_target: raw.clone(),
                                        reason: UnresolvedRefReason::ReExportCycle,
                                    });
                                    continue;
                                }
                                if let Some(h_ext) = state.extractions.get(&target_hdr) {
                                    if h_ext.has_pragma_once
                                        && state.pragma_once_included.contains(&target_hdr)
                                    {
                                        continue;
                                    }
                                    if let Some(guard) = &h_ext.canonical_include_guard {
                                        if state.non_guard_macros.contains(guard)
                                            || state.undef_macros.contains(guard)
                                        {
                                            // Guard macro pre-defined or undef'd before inclusion (C-C18)
                                            state.mark_non_include_taint();
                                            mark_active_ancestors_suppressed(
                                                state,
                                                header_observations,
                                            );
                                            if let Some(obs_map) = header_observations.as_mut() {
                                                if let Some(admission) = admission {
                                                    admission.admit_observation(state, &target_hdr, 0)?;
                                                }
                                                obs_map
                                                    .entry(target_hdr.clone())
                                                    .or_default()
                                                    .push(IncluderHeaderObservation {
                                                        includer_root_tu: state
                                                            .root_file
                                                            .to_string(),
                                                        entry_tainted: true,
                                                        exit_tainted: true,
                                                        suppressed_or_skipped: true,
                                                        prior_non_guard_macros_nonempty: !state
                                                            .non_guard_macros
                                                            .is_empty(),
                                                        prior_decl_names: state
                                                            .decl_table
                                                            .keys()
                                                            .cloned()
                                                            .collect(),
                                                        prior_shadow_names: state
                                                            .ordinary_shadows
                                                            .clone(),
                                                        observed_func_contexts: Vec::new(),
                                                    });
                                            }
                                            continue;
                                        }
                                        if let Some(owner) = state.guard_owners.get(guard) {
                                            if owner == &target_hdr {
                                                continue;
                                            }
                                            // Identical guard collision across separate headers (C-C18 / C-R04-B)
                                            state.mark_non_include_taint();
                                            mark_active_ancestors_suppressed(
                                                state,
                                                header_observations,
                                            );
                                            if let Some(obs_map) = header_observations.as_mut() {
                                                if let Some(admission) = admission {
                                                    admission.admit_observation(state, &target_hdr, 0)?;
                                                }
                                                obs_map
                                                    .entry(target_hdr.clone())
                                                    .or_default()
                                                    .push(IncluderHeaderObservation {
                                                        includer_root_tu: state
                                                            .root_file
                                                            .to_string(),
                                                        entry_tainted: true,
                                                        exit_tainted: true,
                                                        suppressed_or_skipped: true,
                                                        prior_non_guard_macros_nonempty: !state
                                                            .non_guard_macros
                                                            .is_empty(),
                                                        prior_decl_names: state
                                                            .decl_table
                                                            .keys()
                                                            .cloned()
                                                            .collect(),
                                                        prior_shadow_names: state
                                                            .ordinary_shadows
                                                            .clone(),
                                                        observed_func_contexts: Vec::new(),
                                                    });
                                            }
                                            continue;
                                        }
                                        state
                                            .guard_owners
                                            .insert(guard.clone(), target_hdr.clone());
                                        let guard_collides_with_tu =
                                            file_collides_with_guard(state.root_ext, guard)
                                                || state.active_stack.iter().any(|anc| {
                                                    anc != &target_hdr
                                                        && state.extractions.get(anc).is_some_and(
                                                            |anc_ext| {
                                                                file_collides_with_guard(
                                                                    anc_ext, guard,
                                                                )
                                                            },
                                                        )
                                                });
                                        if guard_collides_with_tu {
                                            state.mark_non_include_taint();
                                            mark_active_ancestors_suppressed(
                                                state,
                                                header_observations,
                                            );
                                        }
                                    }
                                    // C-R03-R: Check if any already-active guard macro collides
                                    // with referenced identifiers inside the newly entered header.
                                    let hdr_collides_with_active_guard =
                                        h_ext.has_unsupported_lexing
                                            || state.guard_owners.iter().any(|(g, owner)| {
                                                owner != &target_hdr
                                                    && file_collides_with_guard(h_ext, g)
                                            });
                                    if hdr_collides_with_active_guard {
                                        state.mark_non_include_taint();
                                        mark_active_ancestors_suppressed(
                                            state,
                                            header_observations,
                                        );
                                    }
                                    if h_ext.has_pragma_once {
                                        state.pragma_once_included.insert(target_hdr.clone());
                                    }
                                    let pushed_obs = if let Some(obs_map) =
                                        header_observations.as_mut()
                                    {
                                        if let Some(admission) = admission {
                                            admission.admit_observation(state, &target_hdr, h_ext.func_defs.len())?;
                                        }
                                        let list = obs_map.entry(target_hdr.clone()).or_default();
                                        let obs_idx = list.len();
                                        list.push(IncluderHeaderObservation {
                                            includer_root_tu: state.root_file.to_string(),
                                            entry_tainted: state.tu_tainted,
                                            exit_tainted: state.tu_tainted,
                                            suppressed_or_skipped: false,
                                            prior_non_guard_macros_nonempty: !state
                                                .non_guard_macros
                                                .is_empty(),
                                            prior_decl_names: state
                                                .decl_table
                                                .keys()
                                                .cloned()
                                                .collect(),
                                            prior_shadow_names: state.ordinary_shadows.clone(),
                                            observed_func_contexts: vec![
                                                None;
                                                h_ext.func_defs.len()
                                            ],
                                        });
                                        state
                                            .active_header_obs_stack
                                            .push((target_hdr.clone(), obs_idx));
                                        true
                                    } else {
                                        false
                                    };
                                    state.active_stack.push(target_hdr.clone());
                                    walk_file_items(
                                        &target_hdr,
                                        h_ext,
                                        false,
                                        state,
                                        import_edges,
                                        import_unresolved,
                                        deps,
                                        waiters,
                                        captured_contexts,
                                        global_candidates,
                                        header_observations,
                                        collect_candidates,
                                        admission,
                                    )?;
                                    state.active_stack.pop();
                                    if pushed_obs {
                                        if let Some((popped_hdr, popped_idx)) =
                                            state.active_header_obs_stack.pop()
                                        {
                                            if let Some(obs_map) = header_observations.as_mut() {
                                                if let Some(obs) = obs_map
                                                    .get_mut(&popped_hdr)
                                                    .and_then(|l| l.get_mut(popped_idx))
                                                {
                                                    if state.tu_tainted {
                                                        obs.exit_tainted = true;
                                                    }
                                                }
                                                if state.tu_tainted {
                                                    for (anc_hdr, anc_idx) in
                                                        &state.active_header_obs_stack
                                                    {
                                                        if let Some(anc_obs) = obs_map
                                                            .get_mut(anc_hdr)
                                                            .and_then(|l| l.get_mut(*anc_idx))
                                                        {
                                                            anc_obs.exit_tainted = true;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            IncludeResolve::RejectedHeader(rt) => {
                                state.mark_non_include_taint();
                                mark_active_ancestors_suppressed(state, header_observations);
                                if is_root {
                                    waiters.insert(format!("inc:{rt}"));
                                    import_unresolved.push(UnresolvedReference {
                                        file: cur_file.to_string(),
                                        enclosing_symbol: None,
                                        line: inc.line,
                                        kind: UnresolvedRefKind::Import,
                                        raw_target: raw.clone(),
                                        reason: UnresolvedRefReason::UnsupportedBuildConfig {
                                            detail: "included header excluded by H1-strict C dialect admission".to_string(),
                                        },
                                    });
                                }
                            }
                            IncludeResolve::Ambiguous(cands) => {
                                state.mark_non_include_taint();
                                mark_active_ancestors_suppressed(state, header_observations);
                                if is_root {
                                    for c in &cands {
                                        if state.admitted_headers.contains(c) {
                                            deps.insert(c.clone());
                                        } else {
                                            waiters.insert(format!("inc:{c}"));
                                        }
                                    }
                                    import_unresolved.push(UnresolvedReference {
                                        file: cur_file.to_string(),
                                        enclosing_symbol: None,
                                        line: inc.line,
                                        kind: UnresolvedRefKind::Import,
                                        raw_target: raw.clone(),
                                        reason: UnresolvedRefReason::AmbiguousTarget {
                                            candidates: cands,
                                        },
                                    });
                                }
                            }
                            IncludeResolve::NonRelativeSearchPath(cand) => {
                                state.mark_missing_include_taint();
                                if is_root {
                                    deps.insert(cand);
                                    if let Some(rt) = resolved_rel {
                                        waiters.insert(format!("inc:{rt}"));
                                    }
                                    import_unresolved.push(UnresolvedReference {
                                        file: cur_file.to_string(),
                                        enclosing_symbol: None,
                                        line: inc.line,
                                        kind: UnresolvedRefKind::Import,
                                        raw_target: raw.clone(),
                                        reason: UnresolvedRefReason::UnsupportedBuildConfig {
                                            detail:
                                                "non-relative include requires unknown -I search path"
                                                    .to_string(),
                                        },
                                    });
                                }
                            }
                            IncludeResolve::NonRelativeRejectedSearchPath(cand) => {
                                state.mark_non_include_taint();
                                mark_active_ancestors_suppressed(state, header_observations);
                                if is_root {
                                    waiters.insert(format!("inc:{cand}"));
                                    if let Some(rt) = resolved_rel {
                                        waiters.insert(format!("inc:{rt}"));
                                    }
                                    import_unresolved.push(UnresolvedReference {
                                        file: cur_file.to_string(),
                                        enclosing_symbol: None,
                                        line: inc.line,
                                        kind: UnresolvedRefKind::Import,
                                        raw_target: raw.clone(),
                                        reason: UnresolvedRefReason::UnsupportedBuildConfig {
                                            detail:
                                                "non-relative include targets H1-strict rejected header"
                                                    .to_string(),
                                        },
                                    });
                                }
                            }
                            IncludeResolve::Missing(wait_target) => {
                                state.mark_missing_include_taint();
                                if is_root {
                                    waiters.insert(format!("inc:{wait_target}"));
                                    import_unresolved.push(UnresolvedReference {
                                        file: cur_file.to_string(),
                                        enclosing_symbol: None,
                                        line: inc.line,
                                        kind: UnresolvedRefKind::Import,
                                        raw_target: raw.clone(),
                                        reason: UnresolvedRefReason::ExternalOrMissingModule,
                                    });
                                }
                            }
                        }
                    }
                    CIncludeKind::AngleBracket { raw } => {
                        state.mark_missing_include_taint();
                        if is_root {
                            import_unresolved.push(UnresolvedReference {
                                file: cur_file.to_string(),
                                enclosing_symbol: None,
                                line: inc.line,
                                kind: UnresolvedRefKind::Import,
                                raw_target: raw.clone(),
                                reason: UnresolvedRefReason::ExternalOrMissingModule,
                            });
                        }
                    }
                    CIncludeKind::MacroGenerated { raw } => {
                        state.mark_non_include_taint();
                        if is_root {
                            import_unresolved.push(UnresolvedReference {
                                file: cur_file.to_string(),
                                enclosing_symbol: None,
                                line: inc.line,
                                kind: UnresolvedRefKind::Import,
                                raw_target: raw.clone(),
                                reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                            });
                        }
                    }
                }
            }
            CTopLevelItem::NonGuardMacroDef { name, .. } => {
                state.non_guard_macros.insert(name.clone());
                state.mark_non_include_taint();
            }
            CTopLevelItem::Undef { name, .. } => {
                if !name.is_empty() {
                    state.undef_macros.insert(name.clone());
                    state.non_guard_macros.insert(name.clone());
                }
                state.mark_non_include_taint();
            }
            CTopLevelItem::UnknownDirective { .. }
            | CTopLevelItem::UnsupportedTopLevel { .. } => {
                state.mark_non_include_taint();
            }
            CTopLevelItem::NonGuardConditional {
                macro_names,
                decl_names,
                ..
            } => {
                for m in macro_names {
                    state.non_guard_macros.insert(m.clone());
                }
                for d in decl_names {
                    state.ordinary_shadows.insert(d.clone());
                }
                state.mark_non_include_taint();
            }
            CTopLevelItem::OrdinaryShadow { name, .. } => {
                state.ordinary_shadows.insert(name.clone());
            }
            CTopLevelItem::FuncDecl(fd) => {
                apply_func_decl_to_tu(fd, state);
            }
            CTopLevelItem::FuncDef(def_idx) => {
                if let Some(fdef) = cur_ext.func_defs.get(*def_idx) {
                    if fdef.has_body_preproc_hazard {
                        // C-R03: Preprocessing directives inside a function body/declarator do not
                        // end at lexical scope boundaries; taint the rest of the TU and active headers.
                        state.mark_non_include_taint();
                    }
                    let sym = &cur_ext.symbols[fdef.symbol_idx];
                    let ck = sym.key.to_canonical_string();
                    let is_durable =
                        sym.identity_stability == IrIdentityStability::DurableCanonical;
                    let eff_linkage = apply_func_def_to_tu(
                        cur_file,
                        &ck,
                        is_durable,
                        fdef,
                        state,
                    );
                    if is_root {
                        if let Some(slot) = captured_contexts.get_mut(*def_idx) {
                            if let Some(admission) = admission {
                                if let Some(context) = admission.capture_context(cur_file, *def_idx, state, false)? {
                                    *slot = context;
                                }
                            } else {
                                *slot = capture_call_context(state);
                            }
                        }
                        if collect_candidates && !cur_ext.is_header
                            && !matches!(
                                eff_linkage,
                                EffectiveLinkage::Internal | EffectiveLinkage::StaticInline
                            )
                        {
                            if let Some(admission) = admission {
                                admission.admit_candidate(state.root_file, &ck, fdef)?;
                            }
                            global_candidates.push((
                                fdef.name.clone(),
                                GlobalDefCandidate {
                                    file: cur_file.to_string(),
                                    canonical_key: ck,
                                    effective_linkage: eff_linkage,
                                    sig: fdef.sig.clone(),
                                    is_durable,
                                    has_parse_error: fdef.has_parse_error,
                                    is_conditional: fdef.is_conditional,
                                    provider_tu_complete: false,
                                    from_included_header: false,
                                },
                            ));
                        }
                    } else if !state.root_is_header {
                        if let Some((top_hdr, top_idx)) = state.active_header_obs_stack.last() {
                            if top_hdr == cur_file {
                                if let Some(obs_map) = header_observations.as_mut() {
                                    if let Some(obs) =
                                        obs_map.get_mut(top_hdr).and_then(|l| l.get_mut(*top_idx))
                                    {
                                        if let Some(slot) =
                                            obs.observed_func_contexts.get_mut(*def_idx)
                                        {
                                            *slot = if let Some(admission) = admission {
                                                admission.capture_context(cur_file, *def_idx, state, true)?
                                            } else {
                                                Some(capture_call_context(state))
                                            };
                                        }
                                    }
                                }
                            }
                        }
                        if collect_candidates && !matches!(
                            eff_linkage,
                            EffectiveLinkage::Internal | EffectiveLinkage::StaticInline
                        ) {
                            // C-R04-A: An included header non-static definition is NOT an eligible
                            // external provider, but MUST remain a competing blocker if another TU
                            // defines the same external symbol.
                            if let Some(admission) = admission {
                                admission.admit_candidate(state.root_file, &ck, fdef)?;
                            }
                            global_candidates.push((
                                fdef.name.clone(),
                                GlobalDefCandidate {
                                    file: state.root_file.to_string(),
                                    canonical_key: ck,
                                    effective_linkage: EffectiveLinkage::UnsupportedOrConflicting,
                                    sig: fdef.sig.clone(),
                                    is_durable: false,
                                    has_parse_error: fdef.has_parse_error,
                                    is_conditional: fdef.is_conditional,
                                    provider_tu_complete: false,
                                    from_included_header: true,
                                },
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn apply_func_decl_to_tu(fd: &CFuncDeclInfo, state: &mut TuWalkState<'_>) {
    if state.guard_owners.contains_key(&fd.name) {
        state.mark_non_include_taint();
    }
    if fd.is_conditional || fd.has_parse_error {
        state.ordinary_shadows.insert(fd.name.clone());
        return;
    }
    let next_linkage = compute_next_linkage(
        state.decl_table.get(&fd.name),
        fd.storage,
        fd.has_unsupported_attr,
        &fd.sig,
        state.tu_tainted,
    );
    let in_tu_def = if matches!(
        next_linkage,
        EffectiveLinkage::UnsupportedInline | EffectiveLinkage::UnsupportedOrConflicting
    ) {
        None
    } else {
        state
            .decl_table
            .get(&fd.name)
            .and_then(|prev| prev.in_tu_def.clone())
    };
    state.decl_table.insert(
        fd.name.clone(),
        TuFuncState {
            effective_linkage: next_linkage,
            sig: fd.sig.clone(),
            in_tu_def,
        },
    );
}

fn apply_func_def_to_tu(
    cur_file: &str,
    ck: &str,
    is_durable: bool,
    fdef: &CFuncDefInfo,
    state: &mut TuWalkState<'_>,
) -> EffectiveLinkage {
    if state.guard_owners.contains_key(&fdef.name) {
        state.mark_non_include_taint();
    }
    if fdef.is_conditional {
        state.ordinary_shadows.insert(fdef.name.clone());
        return EffectiveLinkage::UnsupportedOrConflicting;
    }
    if state
        .decl_table
        .get(&fdef.name)
        .is_some_and(|prev| prev.in_tu_def.is_some())
    {
        // C-R04-B: Never overwrite an existing conflicting physical definition in the same TU.
        state.decl_table.insert(
            fdef.name.clone(),
            TuFuncState {
                effective_linkage: EffectiveLinkage::UnsupportedOrConflicting,
                sig: fdef.sig.clone(),
                in_tu_def: None,
            },
        );
        return EffectiveLinkage::UnsupportedOrConflicting;
    }
    let next_linkage = compute_next_linkage(
        state.decl_table.get(&fdef.name),
        fdef.storage,
        fdef.has_unsupported_attr,
        &fdef.sig,
        state.tu_tainted,
    );
    let clean = !fdef.has_parse_error && !fdef.is_conditional && !fdef.has_unsupported_attr;
    state.decl_table.insert(
        fdef.name.clone(),
        TuFuncState {
            effective_linkage: next_linkage,
            sig: fdef.sig.clone(),
            in_tu_def: Some((cur_file.to_string(), ck.to_string(), is_durable, clean)),
        },
    );
    next_linkage
}

fn compute_next_linkage(
    prev: Option<&TuFuncState>,
    storage: CStorageSpec,
    has_unsupported_attr: bool,
    sig: &CSigStatus,
    tu_tainted: bool,
) -> EffectiveLinkage {
    if has_unsupported_attr || storage == CStorageSpec::Unsupported {
        return EffectiveLinkage::UnsupportedOrConflicting;
    }
    if matches!(storage, CStorageSpec::BareInline | CStorageSpec::ExternInline) {
        return EffectiveLinkage::UnsupportedInline;
    }
    if let Some(p) = prev {
        if matches!(
            p.effective_linkage,
            EffectiveLinkage::UnsupportedInline
                | EffectiveLinkage::UnsupportedOrConflicting
                | EffectiveLinkage::UncertainTainted
        ) {
            return EffectiveLinkage::UnsupportedOrConflicting;
        }
        if p.sig != *sig {
            return EffectiveLinkage::UnsupportedOrConflicting;
        }
        match storage {
            CStorageSpec::Static => {
                if p.effective_linkage == EffectiveLinkage::External {
                    // `extern` followed by `static` is a linkage conflict in C.
                    EffectiveLinkage::UnsupportedOrConflicting
                } else {
                    EffectiveLinkage::Internal
                }
            }
            CStorageSpec::StaticInline => {
                if p.effective_linkage == EffectiveLinkage::External {
                    EffectiveLinkage::UnsupportedOrConflicting
                } else {
                    EffectiveLinkage::StaticInline
                }
            }
            CStorageSpec::Extern | CStorageSpec::Default => {
                // ISO C 6.2.2p4: `extern` or non-static decl inherits prior internal linkage!
                p.effective_linkage
            }
            _ => EffectiveLinkage::UnsupportedOrConflicting,
        }
    } else {
        match storage {
            CStorageSpec::Static => {
                if tu_tainted {
                    EffectiveLinkage::UncertainTainted
                } else {
                    EffectiveLinkage::Internal
                }
            }
            CStorageSpec::StaticInline => {
                if tu_tainted {
                    EffectiveLinkage::UncertainTainted
                } else {
                    EffectiveLinkage::StaticInline
                }
            }
            CStorageSpec::Extern | CStorageSpec::Default => {
                if tu_tainted {
                    EffectiveLinkage::UncertainTainted
                } else {
                    EffectiveLinkage::External
                }
            }
            _ => EffectiveLinkage::UnsupportedOrConflicting,
        }
    }
}

fn c_declaration_nodes(ext: &CFileExtraction) -> BTreeMap<String, IrNode> {
    let mut nodes = BTreeMap::new();
    let mod_ck = c_module_canonical_key(&ext.rel_path);
    nodes.insert(
        mod_ck.clone(),
        IrNode {
            canonical_key: mod_ck,
            file_path: ext.rel_path.clone(),
            module_name: ext.module_name.clone(),
            container: None,
            name: "<module>".to_string(),
            qualified_name: "<module>".to_string(),
            kind: "module".to_string(),
            start_line: 1,
            end_line: 1,
            identity_kind: NodeIdentityKind::Module,
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: false,
            ast_v2_fp: None,
            resolution_fp: ext.resolution_fp.clone(),
            docstring: None,
        },
    );

    for sym in &ext.symbols {
        let ck = sym.key.to_canonical_string();
        nodes.insert(
            ck.clone(),
            IrNode {
                canonical_key: ck,
                file_path: ext.rel_path.clone(),
                module_name: ext.module_name.clone(),
                container: None,
                name: sym.name.clone(),
                qualified_name: sym.qualified_name.clone(),
                kind: sym.kind.clone(),
                start_line: sym.start_line,
                end_line: sym.end_line,
                identity_kind: NodeIdentityKind::Symbol,
                identity_stability: sym.identity_stability,
                has_parse_error: sym.has_parse_error,
                ast_v2_fp: sym.fingerprint.as_ref().map(|f| f.as_storage_string()),
                resolution_fp: ext.resolution_fp.clone(),
                docstring: None,
            },
        );
    }

    nodes
}

fn resolve_single_c_file(
    ext: &CFileExtraction,
    eval: &TuFileEvalOutcome,
    contexts: &[CapturedCallContext],
    global_candidates: &BTreeMap<String, Vec<GlobalDefCandidate>>,
    header_observations: Option<&[IncluderHeaderObservation]>,
    emit_declarations: bool,
    mut output: Option<&mut ResolverOutputAdmission>,
) -> Result<PerFileResolution, ResourceBudgetError> {
    let mut res = PerFileResolution {
        deps: eval.deps.clone(),
        waiters: eval.waiters.clone(),
        edges: eval.import_edges.clone(),
        unresolved: eval.import_unresolved.clone(),
        ..Default::default()
    };

    if emit_declarations {
        res.nodes = c_declaration_nodes(ext);
    }
    ResolverOutputAdmission::record_step(&mut output, &res.edges, &res.unresolved)?;
    for cs in &ext.call_sites {
        let fdef = &ext.func_defs[cs.func_def_idx];
        let enc_ck = ext.symbols[cs.enclosing_symbol_idx]
            .key
            .to_canonical_string();
        let ctx = &contexts[cs.func_def_idx];

        let _query = output.as_mut().map(|admission| {
            compact_driver::admit_call_query(admission, ext, cs, global_candidates, header_observations)
        }).transpose()?;
        resolve_c_call_site(
            ext,
            fdef,
            cs,
            &enc_ck,
            ctx,
            global_candidates,
            header_observations,
            &mut res,
        );
        ResolverOutputAdmission::record_step(&mut output, &res.edges, &res.unresolved)?;
    }

    res.unresolved.sort();
    res.unresolved.dedup();
    let completeness = if eval.final_tu_tainted
        || ext.has_top_level_parse_error
        || ext.has_unsupported_lexing
        || !res.unresolved.is_empty()
    {
        IrResolutionCompleteness::ConservativeApproximate
    } else {
        IrResolutionCompleteness::Complete
    };

    res.file_summary = Some(FileIrSummary {
        rel_path: ext.rel_path.clone(),
        module_name: ext.module_name.clone(),
        content_blake3: ext.body_fp.clone(),
        body_fp: ext.body_fp.clone(),
        resolution_fp: ext.resolution_fp.clone(),
        resolution_completeness: completeness,
        has_wildcard_import: false,
        parse_error_count: ext.parse_error_count,
        capability: FileCapability {
            language: "c".to_string(),
            analysis_tier: 1,
            parse_status: ext.parse_status.as_str().to_string(),
            symbol_resolution: "ast_v2_local".to_string(),
            call_graph: "c_ast_v2_cross_file".to_string(),
            unresolved_references: res.unresolved.len() as u32,
        },
    });

    Ok(res)
}

#[allow(clippy::too_many_arguments)]
fn resolve_c_call_site(
    ext: &CFileExtraction,
    fdef: &CFuncDefInfo,
    cs: &CCallSite,
    enc_ck: &str,
    ctx: &CapturedCallContext,
    global_candidates: &BTreeMap<String, Vec<GlobalDefCandidate>>,
    header_observations: Option<&[IncluderHeaderObservation]>,
    res: &mut PerFileResolution,
) {
    let push_unres = |res: &mut PerFileResolution, reason: UnresolvedRefReason| {
        res.unresolved.push(UnresolvedReference {
            file: ext.rel_path.clone(),
            enclosing_symbol: Some(enc_ck.to_string()),
            line: cs.line,
            kind: UnresolvedRefKind::Call,
            raw_target: cs.raw_target.clone(),
            reason,
        });
    };

    if cs.has_parse_error || fdef.has_parse_error {
        push_unres(res, UnresolvedRefReason::ParseErrorInSite);
        return;
    }
    if fdef.is_conditional || cs.has_prior_body_preproc_hazard || cs.has_generic_in_expr {
        push_unres(res, UnresolvedRefReason::MacroOrCfgUnsupported);
        return;
    }

    let callee = match &cs.kind {
        CCallKind::DynamicIndirect(_) => {
            push_unres(res, UnresolvedRefReason::DynamicCallee);
            return;
        }
        CCallKind::DirectIdent(name) => name.as_str(),
    };

    if cs.shadowed_by_local || ctx.ordinary_shadows.contains(callee) {
        push_unres(res, UnresolvedRefReason::DynamicCallee);
        return;
    }
    if cs.shadowed_by_block_func_decl {
        push_unres(
            res,
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "block-scope function declaration unsupported".to_string(),
            },
        );
        return;
    }
    if ctx.non_guard_macros.contains(callee)
        || ctx.active_guard_macros.contains(callee)
        || ctx.tu_tainted
    {
        let reason = if ctx.only_missing_include_taint
            && !ctx.non_guard_macros.contains(callee)
            && !ctx.active_guard_macros.contains(callee)
        {
            UnresolvedRefReason::ExternalOrMissingModule
        } else {
            UnresolvedRefReason::MacroOrCfgUnsupported
        };
        push_unres(res, reason);
        return;
    }

    // C-C18 / C-R03-R: Calls nested inside arguments of an undeclared or macro invocation cannot be proven.
    for outer in &cs.enclosing_call_targets {
        if ctx.non_guard_macros.contains(outer)
            || ctx.active_guard_macros.contains(outer)
            || !ctx.decl_table.contains_key(outer)
        {
            push_unres(res, UnresolvedRefReason::MacroOrCfgUnsupported);
            return;
        }
    }

    // C-C17 / C-R04-B: For calls physically located inside a `.h` file, verify positive
    // context-independence across ALL actual includer `.c` TUs in the workspace.
    if ext.is_header {
        let Some(obs_list) = header_observations else {
            push_unres(
                res,
                UnresolvedRefReason::UnsupportedBuildConfig {
                    detail: "header-originating call lacks supporting C translation unit includer"
                        .to_string(),
                },
            );
            return;
        };
        if obs_list.is_empty() {
            push_unres(
                res,
                UnresolvedRefReason::UnsupportedBuildConfig {
                    detail: "header-originating call lacks supporting C translation unit includer"
                        .to_string(),
                },
            );
            return;
        }
        let standalone_decl = ctx.decl_table.get(callee);
        for obs in obs_list {
            if obs.includer_root_tu != ext.rel_path {
                res.deps.insert(obs.includer_root_tu.clone());
            }
            if obs.entry_tainted
                || obs.exit_tainted
                || obs.suppressed_or_skipped
                || obs.prior_non_guard_macros_nonempty
                || obs.prior_decl_names.contains(callee)
                || obs.prior_shadow_names.contains(callee)
            {
                push_unres(res, UnresolvedRefReason::MacroOrCfgUnsupported);
                return;
            }
            let Some(Some(inc_ctx)) = obs.observed_func_contexts.get(cs.func_def_idx) else {
                push_unres(res, UnresolvedRefReason::MacroOrCfgUnsupported);
                return;
            };
            if inc_ctx.tu_tainted
                || inc_ctx.non_guard_macros.contains(callee)
                || inc_ctx.active_guard_macros.contains(callee)
                || inc_ctx.ordinary_shadows.contains(callee)
                || inc_ctx.decl_table.get(callee) != standalone_decl
            {
                push_unres(res, UnresolvedRefReason::MacroOrCfgUnsupported);
                return;
            }
        }
    }

    let Some(decl) = ctx.decl_table.get(callee) else {
        push_unres(res, UnresolvedRefReason::UnboundName);
        return;
    };

    match decl.effective_linkage {
        EffectiveLinkage::UnsupportedInline => {
            push_unres(
                res,
                UnresolvedRefReason::UnsupportedBuildConfig {
                    detail: "bare inline / extern inline linkage unsupported".to_string(),
                },
            );
            return;
        }
        EffectiveLinkage::UnsupportedOrConflicting => {
            push_unres(
                res,
                UnresolvedRefReason::UnsupportedBuildConfig {
                    detail: "conflicting or unsupported declaration linkage/attributes".to_string(),
                },
            );
            return;
        }
        EffectiveLinkage::UncertainTainted => {
            push_unres(res, UnresolvedRefReason::MacroOrCfgUnsupported);
            return;
        }
        EffectiveLinkage::Internal
        | EffectiveLinkage::StaticInline
        | EffectiveLinkage::External => {}
    }

    let (decl_params, is_variadic) = match &decl.sig {
        CSigStatus::Supported {
            params,
            is_variadic,
            ..
        } => (params, *is_variadic),
        CSigStatus::Unsupported { reason } => {
            if decl.effective_linkage == EffectiveLinkage::External {
                res.waiters.insert(format!("sym:{callee}"));
                if let Some(cands) = global_candidates.get(callee) {
                    for c in cands {
                        if c.file != ext.rel_path {
                            res.deps.insert(c.file.clone());
                        }
                    }
                }
            }
            push_unres(
                res,
                UnresolvedRefReason::UnsupportedBuildConfig {
                    detail: reason.clone(),
                },
            );
            return;
        }
    };

    if is_variadic {
        push_unres(
            res,
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "variadic function calls unsupported".to_string(),
            },
        );
        return;
    }

    if cs.args.len() != decl_params.len() {
        push_unres(res, UnresolvedRefReason::SymbolNotFoundInModule);
        return;
    }

    // D-CR01 (R01-A): Require positively established argument compatibility for every argument.
    let all_args_compatible = cs
        .args
        .iter()
        .zip(decl_params.iter())
        .all(|(arg, param)| c_call_arg_matches_param(arg, param));
    if !all_args_compatible {
        if decl.effective_linkage == EffectiveLinkage::External {
            res.waiters.insert(format!("sym:{callee}"));
            if let Some(cands) = global_candidates.get(callee) {
                for c in cands {
                    if c.file != ext.rel_path {
                        res.deps.insert(c.file.clone());
                    }
                }
            }
        }
        push_unres(
            res,
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "call-site argument type compatibility not positively established"
                    .to_string(),
            },
        );
        return;
    }

    match decl.effective_linkage {
        EffectiveLinkage::Internal | EffectiveLinkage::StaticInline => {
            let Some((def_file, def_ck, is_durable, clean)) = &decl.in_tu_def else {
                push_unres(res, UnresolvedRefReason::SymbolNotFoundInModule);
                return;
            };
            if !*is_durable {
                push_unres(
                    res,
                    UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                        candidates: vec![def_ck.clone()],
                    },
                );
                return;
            }
            if !*clean {
                push_unres(res, UnresolvedRefReason::ParseErrorInSite);
                return;
            }
            if def_file != &ext.rel_path {
                res.deps.insert(def_file.clone());
            }
            let prov_kind = if def_file == &ext.rel_path {
                EdgeProvenanceKind::LexicalDirectCall
            } else {
                EdgeProvenanceKind::ImportedDirectCall
            };
            res.edges.push(IrEdge::new(
                enc_ck,
                def_ck.clone(),
                RelationKind::Calls,
                prov_kind,
                &ext.rel_path,
                cs.line,
                vec![format!("{callee}()")],
            ));
        }
        EffectiveLinkage::External => {
            let Some(cands) = global_candidates.get(callee) else {
                res.waiters.insert(format!("sym:{callee}"));
                push_unres(res, UnresolvedRefReason::ExternalOrMissingModule);
                return;
            };
            for c in cands {
                if c.file != ext.rel_path {
                    res.deps.insert(c.file.clone());
                }
            }
            if cands.len() > 1 {
                let mut cand_keys: Vec<String> =
                    cands.iter().map(|c| c.canonical_key.clone()).collect();
                cand_keys.sort();
                cand_keys.dedup();
                if cand_keys.len() == 1 {
                    res.waiters.insert(format!("sym:{callee}"));
                    push_unres(
                        res,
                        UnresolvedRefReason::UnsupportedBuildConfig {
                            detail: "header-included definition appears across multiple translation units"
                                .to_string(),
                        },
                    );
                } else {
                    push_unres(
                        res,
                        UnresolvedRefReason::AmbiguousTarget {
                            candidates: cand_keys,
                        },
                    );
                }
                return;
            }
            let cand = &cands[0];
            if cand.from_included_header {
                res.waiters.insert(format!("sym:{callee}"));
                push_unres(
                    res,
                    UnresolvedRefReason::UnsupportedBuildConfig {
                        detail: "provider definition only visible from included header".to_string(),
                    },
                );
                return;
            }
            if !cand.is_durable {
                res.waiters.insert(format!("sym:{callee}"));
                push_unres(
                    res,
                    UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                        candidates: vec![cand.canonical_key.clone()],
                    },
                );
                return;
            }
            if !cand.is_positively_eligible() {
                res.waiters.insert(format!("sym:{callee}"));
                let reason = if cand.has_parse_error {
                    UnresolvedRefReason::ParseErrorInSite
                } else if cand.is_conditional || !cand.provider_tu_complete {
                    UnresolvedRefReason::MacroOrCfgUnsupported
                } else {
                    UnresolvedRefReason::UnsupportedBuildConfig {
                        detail: "provider definition ineligible".to_string(),
                    }
                };
                push_unres(res, reason);
                return;
            }
            if cand.sig != decl.sig {
                // C-C15: Positive function type compatibility check failed.
                res.waiters.insert(format!("sym:{callee}"));
                push_unres(res, UnresolvedRefReason::SymbolNotFoundInModule);
                return;
            }
            let prov_kind = if cand.file == ext.rel_path {
                EdgeProvenanceKind::LexicalDirectCall
            } else {
                EdgeProvenanceKind::ImportedDirectCall
            };
            res.edges.push(IrEdge::new(
                enc_ck,
                cand.canonical_key.clone(),
                RelationKind::Calls,
                prov_kind,
                &ext.rel_path,
                cs.line,
                vec![format!("{callee}()")],
            ));
        }
        _ => {}
    }
}

fn c_call_arg_matches_param(arg: &CCallArg, param: &CSimpleType) -> bool {
    match arg {
        CCallArg::ExactScalarType(arg_ty) => arg_ty == param,
        CCallArg::OrdinaryStringLiteral => {
            param.base == CSimpleBaseType::Char
                && param.base_const
                && !param.base_volatile
                && param.ptr_quals.len() == 1
        }
        CCallArg::Unsupported => false,
    }
}

// ============================================================================
// CIRV v2 lossless rkyv DTOs
// ============================================================================

#[derive(Archive, RkyvSerialize, RkyvDeserialize)]
struct CSymbolDto {
    canonical_key: String,
    name: String,
    qualified_name: String,
    kind: String,
    start_line: u32,
    end_line: u32,
    header_start_byte: usize,
    decl_start_byte: usize,
    decl_end_byte: usize,
    stmt_end_byte: usize,
    name_start_byte: usize,
    name_end_byte: usize,
    is_durable: bool,
    has_parse_error: bool,
    fingerprint_str: Option<String>,
    is_conditional: bool,
}

#[derive(Archive, RkyvSerialize, RkyvDeserialize)]
pub(crate) struct CFileExtractDto {
    rel_path: String,
    module_name: String,
    pub(crate) admission_rule_ver: u32,
    is_header: bool,
    is_admitted: bool,
    parse_status: u8,
    parse_error_count: u32,
    has_top_level_parse_error: bool,
    has_unsupported_lexing: bool,
    has_pragma_once: bool,
    canonical_include_guard: Option<String>,
    symbols: Vec<CSymbolDto>,
    func_defs: Vec<CFuncDefInfo>,
    top_level_items: Vec<CTopLevelItem>,
    call_sites: Vec<CCallSite>,
    referenced_idents: Vec<String>,
    body_fp: String,
    provider_fp: String,
    pub(crate) resolution_fp: String,
}

impl CFileExtractDto {
    fn from_extraction(ext: &CFileExtraction) -> Self {
        Self {
            rel_path: ext.rel_path.clone(),
            module_name: ext.module_name.clone(),
            admission_rule_ver: ext.admission_rule_ver,
            is_header: ext.is_header,
            is_admitted: ext.is_admitted,
            parse_status: ext.parse_status as u8,
            parse_error_count: ext.parse_error_count,
            has_top_level_parse_error: ext.has_top_level_parse_error,
            has_unsupported_lexing: ext.has_unsupported_lexing,
            has_pragma_once: ext.has_pragma_once,
            canonical_include_guard: ext.canonical_include_guard.clone(),
            symbols: ext
                .symbols
                .iter()
                .map(|s| CSymbolDto {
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
                    is_conditional: s.is_conditional,
                })
                .collect(),
            func_defs: ext.func_defs.clone(),
            top_level_items: ext.top_level_items.clone(),
            call_sites: ext.call_sites.clone(),
            referenced_idents: ext.referenced_idents.clone(),
            body_fp: ext.body_fp.clone(),
            provider_fp: ext.provider_fp.clone(),
            resolution_fp: ext.resolution_fp.clone(),
        }
    }

    fn into_extraction(self) -> Result<CFileExtraction, IrCacheError> {
        let parse_status = match self.parse_status {
            0 => CParseStatus::Ok,
            1 => CParseStatus::PartialError,
            2 => CParseStatus::Failed,
            other => {
                return Err(IrCacheError::Codec(format!(
                    "invalid CParseStatus code {other}"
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
            symbols.push(CSymbol {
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
                is_conditional: s.is_conditional,
            });
        }
        Ok(CFileExtraction {
            rel_path: self.rel_path,
            module_name: self.module_name,
            admission_rule_ver: self.admission_rule_ver,
            is_header: self.is_header,
            is_admitted: self.is_admitted,
            parse_status,
            parse_error_count: self.parse_error_count,
            has_top_level_parse_error: self.has_top_level_parse_error,
            has_unsupported_lexing: self.has_unsupported_lexing,
            has_pragma_once: self.has_pragma_once,
            canonical_include_guard: self.canonical_include_guard,
            symbols,
            func_defs: self.func_defs,
            top_level_items: self.top_level_items,
            call_sites: self.call_sites,
            referenced_idents: self.referenced_idents,
            body_fp: self.body_fp,
            provider_fp: self.provider_fp,
            resolution_fp: self.resolution_fp,
        })
    }
}

#[derive(Archive, RkyvSerialize, RkyvDeserialize)]
struct CNodeDto {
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

#[derive(Archive, RkyvSerialize, RkyvDeserialize)]
struct CEdgeDto {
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
struct CUnresDto {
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
struct CFileResolvedDto {
    nodes: Vec<CNodeDto>,
    edges: Vec<CEdgeDto>,
    unresolved: Vec<CUnresDto>,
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
    known_rejected_headers: Vec<String>,
}

fn inspect_c_header(bytes: &[u8]) -> Result<(u32, &[u8]), IrCacheError> {
    if bytes.len() < C_IR_CACHE_HEADER_LEN || &bytes[..8] != C_IR_CACHE_MAGIC {
        return Err(IrCacheError::Codec("invalid CIRV magic header".to_string()));
    }
    let parsed_ver = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    Ok((parsed_ver, &bytes[C_IR_CACHE_HEADER_LEN..]))
}

fn validate_c_header(bytes: &[u8]) -> Result<&[u8], IrCacheError> {
    let (parsed_ver, body) = inspect_c_header(bytes)?;
    if parsed_ver != C_IR_CACHE_FORMAT_VER {
        return Err(IrCacheError::IncompatiblePartition(format!(
            "C cache payload version {parsed_ver} != expected {C_IR_CACHE_FORMAT_VER}"
        )));
    }
    Ok(body)
}

fn encode_c_parsed_v2(ext: &CFileExtraction) -> Result<Vec<u8>, IrCacheError> {
    let dto = CFileExtractDto::from_extraction(ext);
    let body = encode_rkyv(&dto)?;
    let mut out = Vec::with_capacity(C_IR_CACHE_HEADER_LEN + body.len());
    out.extend_from_slice(C_IR_CACHE_MAGIC);
    out.extend_from_slice(&C_IR_CACHE_FORMAT_VER.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

fn decode_c_parsed_v2(
    bytes: &[u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
) -> Result<CFileExtraction, IrCacheError> {
    let body = validate_c_header(bytes)?;
    let dto: CFileExtractDto = decode_rkyv(body, max_blob_bytes, max_total_bytes, decoded_acc)?;
    dto.into_extraction()
}

fn encode_c_resolved_v2(
    res: &PerFileResolution,
    known_rejected_headers: &BTreeSet<String>,
) -> Result<Vec<u8>, IrCacheError> {
    let summary = res.file_summary.as_ref().ok_or_else(|| {
        IrCacheError::Integrity("missing FileIrSummary during CIRV encode".to_string())
    })?;
    let dto = CFileResolvedDto {
        nodes: res
            .nodes
            .values()
            .map(|n| CNodeDto {
                canonical_key: n.canonical_key.clone(),
                file_path: n.file_path.clone(),
                module_name: n.module_name.clone(),
                name: n.name.clone(),
                qualified_name: n.qualified_name.clone(),
                kind: n.kind.clone(),
                start_line: n.start_line,
                end_line: n.end_line,
                is_module: n.identity_kind == NodeIdentityKind::Module,
                is_durable: n.identity_stability == IrIdentityStability::DurableCanonical,
                has_parse_error: n.has_parse_error,
                ast_v2_fp: n.ast_v2_fp.clone(),
                resolution_fp: n.resolution_fp.clone(),
            })
            .collect(),
        edges: res
            .edges
            .iter()
            .map(|e| CEdgeDto {
                src: e.src.clone(),
                dst: e.dst.clone(),
                relation: e.relation as u8,
                confidence: e.confidence as u8,
                prov_kind: match e.provenance.kind {
                    EdgeProvenanceKind::RelativeImportModule => 0,
                    EdgeProvenanceKind::LexicalDirectCall => 1,
                    EdgeProvenanceKind::ImportedDirectCall => 2,
                    _ => 255,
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
                let (reason_tag, reason_text, candidates) = match &u.reason {
                    UnresolvedRefReason::ExternalOrMissingModule => (0, String::new(), Vec::new()),
                    UnresolvedRefReason::SymbolNotFoundInModule => (1, String::new(), Vec::new()),
                    UnresolvedRefReason::UnboundName => (2, String::new(), Vec::new()),
                    UnresolvedRefReason::DynamicCallee => (3, String::new(), Vec::new()),
                    UnresolvedRefReason::AmbiguousTarget { candidates } => {
                        (4, String::new(), candidates.clone())
                    }
                    UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } => {
                        (5, String::new(), candidates.clone())
                    }
                    UnresolvedRefReason::ParseErrorInSite => (6, String::new(), Vec::new()),
                    UnresolvedRefReason::ReExportCycle => (7, String::new(), Vec::new()),
                    UnresolvedRefReason::UnsupportedBuildConfig { detail } => {
                        (8, detail.clone(), Vec::new())
                    }
                    UnresolvedRefReason::MacroOrCfgUnsupported => (9, String::new(), Vec::new()),
                    _ => (10, String::new(), Vec::new()),
                };
                CUnresDto {
                    file: u.file.clone(),
                    enclosing_symbol: u.enclosing_symbol.clone(),
                    line: u.line,
                    kind: match u.kind {
                        UnresolvedRefKind::Import => 0,
                        UnresolvedRefKind::Call => 1,
                        _ => 2,
                    },
                    raw_target: u.raw_target.clone(),
                    reason_tag,
                    reason_text,
                    candidates,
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
        module_deps: res.deps.iter().cloned().collect(),
        waiters: res.waiters.iter().cloned().collect(),
        known_rejected_headers: known_rejected_headers.iter().cloned().collect(),
    };
    let body = encode_rkyv(&dto)?;
    let mut out = Vec::with_capacity(C_IR_CACHE_HEADER_LEN + body.len());
    out.extend_from_slice(C_IR_CACHE_MAGIC);
    out.extend_from_slice(&C_IR_CACHE_FORMAT_VER.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

fn decode_c_resolved_v2(
    bytes: &[u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
) -> Result<(PerFileResolution, Vec<String>), IrCacheError> {
    let body = validate_c_header(bytes)?;
    let dto: CFileResolvedDto = decode_rkyv(body, max_blob_bytes, max_total_bytes, decoded_acc)?;
    let mut nodes = BTreeMap::new();
    for n in dto.nodes {
        nodes.insert(
            n.canonical_key.clone(),
            IrNode {
                canonical_key: n.canonical_key,
                file_path: n.file_path,
                module_name: n.module_name,
                container: None,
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
                identity_stability: if n.is_durable {
                    IrIdentityStability::DurableCanonical
                } else {
                    IrIdentityStability::SnapshotOrdinalOnly
                },
                has_parse_error: n.has_parse_error,
                ast_v2_fp: n.ast_v2_fp,
                resolution_fp: n.resolution_fp,
                docstring: None,
            },
        );
    }

    let mut edges = Vec::with_capacity(dto.edges.len());
    for e in dto.edges {
        let relation = match e.relation {
            0 => RelationKind::Calls,
            1 => RelationKind::ImportsFrom,
            _ => {
                return Err(IrCacheError::Codec(format!(
                    "invalid CEdgeDto relation {}",
                    e.relation
                )))
            }
        };
        let confidence = match e.confidence {
            0 => Confidence::Extracted,
            1 => Confidence::Inferred,
            _ => {
                return Err(IrCacheError::Codec(format!(
                    "invalid CEdgeDto confidence {}",
                    e.confidence
                )))
            }
        };
        let prov_kind = match e.prov_kind {
            0 => EdgeProvenanceKind::RelativeImportModule,
            1 => EdgeProvenanceKind::LexicalDirectCall,
            2 => EdgeProvenanceKind::ImportedDirectCall,
            _ => {
                return Err(IrCacheError::Codec(format!(
                    "invalid CEdgeDto prov_kind {}",
                    e.prov_kind
                )))
            }
        };
        edges.push(IrEdge {
            src: e.src,
            dst: e.dst,
            relation,
            confidence,
            provenance: EdgeProvenance {
                kind: prov_kind,
                site_file: e.site_file,
                site_line: e.site_line,
                evidence: e.evidence,
            },
        });
    }

    let mut unresolved = Vec::with_capacity(dto.unresolved.len());
    for u in dto.unresolved {
        let kind = match u.kind {
            0 => UnresolvedRefKind::Import,
            1 => UnresolvedRefKind::Call,
            _ => UnresolvedRefKind::Reference,
        };
        let reason = match u.reason_tag {
            0 => UnresolvedRefReason::ExternalOrMissingModule,
            1 => UnresolvedRefReason::SymbolNotFoundInModule,
            2 => UnresolvedRefReason::UnboundName,
            3 => UnresolvedRefReason::DynamicCallee,
            4 => UnresolvedRefReason::AmbiguousTarget {
                candidates: u.candidates,
            },
            5 => UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                candidates: u.candidates,
            },
            6 => UnresolvedRefReason::ParseErrorInSite,
            7 => UnresolvedRefReason::ReExportCycle,
            8 => UnresolvedRefReason::UnsupportedBuildConfig {
                detail: u.reason_text,
            },
            9 => UnresolvedRefReason::MacroOrCfgUnsupported,
            _ => UnresolvedRefReason::UnrepresentableSymbolName,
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

    Ok((
        PerFileResolution {
            nodes,
            edges,
            unresolved,
            file_summary: Some(FileIrSummary {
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
                    language: "c".to_string(),
                    analysis_tier: 1,
                    parse_status: dto.parse_status,
                    symbol_resolution: "ast_v2_local".to_string(),
                    call_graph: "c_ast_v2_cross_file".to_string(),
                    unresolved_references: dto.unresolved_count,
                },
            }),
            deps: dto.module_deps.into_iter().collect(),
            waiters: dto.waiters.into_iter().collect(),
        },
        dto.known_rejected_headers,
    ))
}

mod compact_driver {
    use super::*;
    use crate::c_lang::extract_c_file_with_syntax;
    use crate::compact_ir::CompactGraphSink;
    use crate::export_index::{ExportSummaryIndex, SummaryCapacity};
    use crate::partition_driver::{
        admit_partition_index, admit_working_set, compact_error, declaration_file, mul_work,
        DependencySink, LanguagePartitionDriver, RustBatchScratch, SourceBatch, SourceBatches,
    };
    use crate::publish::PublishError;
    use crate::resource::{AdmissionGuard, ResourceGovernor};
    use crate::workspace_ir::PartitionKind;
    use std::mem::size_of;
    use tree_sitter::Parser;

    type CallNames = BTreeMap<usize, BTreeSet<String>>;
    type PartitionCallNames = BTreeMap<String, CallNames>;

    #[derive(Default)]
    pub(crate) struct CPartitionDriver {
        parser: Option<Parser>,
        exports: ExportSummaryIndex<CFileExtraction>,
        call_names: ExportSummaryIndex<CallNames>,
    }

    fn tree_row<K, V>() -> usize {
        // Allow a complete node's key, value, and child slots per inserted row.
        12 * (size_of::<(K, V)>() + size_of::<usize>()) + 128
    }

    fn name_row() -> usize { tree_row::<String, ()>() }

    fn signature_bytes(bytes: &mut SummaryCapacity, sig: &CSigStatus) -> Result<(), ResourceBudgetError> {
        match sig {
            CSigStatus::Supported { ret, params, .. } => {
                bytes.rows(params)?;
                bytes.rows(&ret.ptr_quals)?;
                for param in params {
                    bytes.rows(&param.ptr_quals)?;
                }
                Ok(())
            }
            CSigStatus::Unsupported { reason } => bytes.text(reason),
        }
    }

    fn include_bytes(bytes: &mut SummaryCapacity, inc: &CIncludeKind) -> Result<(), ResourceBudgetError> {
        match inc {
            CIncludeKind::Quoted { raw, resolved_rel } => {
                bytes.text(raw)?;
                bytes.texts(resolved_rel)
            }
            CIncludeKind::AngleBracket { raw } | CIncludeKind::MacroGenerated { raw } => bytes.text(raw),
        }
    }

    fn export_capacity(ext: &CFileExtraction) -> Result<SummaryCapacity, ResourceBudgetError> {
        let mut bytes = SummaryCapacity::default();
        bytes.texts([&ext.rel_path, &ext.module_name, &ext.body_fp, &ext.resolution_fp, &ext.provider_fp])?;
        bytes.texts(&ext.canonical_include_guard)?;
        bytes.rows(&ext.symbols)?;
        for sym in &ext.symbols {
            bytes.key(&sym.key)?;
            bytes.texts([&sym.name, &sym.qualified_name, &sym.kind])?;
            bytes.fingerprint(&sym.fingerprint)?;
        }
        bytes.rows(&ext.func_defs)?;
        for def in &ext.func_defs {
            bytes.text(&def.name)?;
            signature_bytes(&mut bytes, &def.sig)?;
        }
        bytes.strings(&ext.referenced_idents)?;
        bytes.rows(&ext.top_level_items)?;
        for item in &ext.top_level_items {
            match item {
                CTopLevelItem::Include(inc) => include_bytes(&mut bytes, &inc.kind)?,
                CTopLevelItem::FuncDecl(decl) => {
                    bytes.text(&decl.name)?;
                    signature_bytes(&mut bytes, &decl.sig)?;
                }
                CTopLevelItem::NonGuardMacroDef { name, .. }
                | CTopLevelItem::Undef { name, .. }
                | CTopLevelItem::UnknownDirective { raw: name, .. }
                | CTopLevelItem::OrdinaryShadow { name, .. } => bytes.text(name)?,
                CTopLevelItem::NonGuardConditional { macro_names, decl_names, .. } => {
                    bytes.strings(macro_names)?;
                    bytes.strings(decl_names)?;
                }
                CTopLevelItem::FuncDef(_) | CTopLevelItem::UnsupportedTopLevel { .. } => {}
            }
        }
        Ok(bytes)
    }

    fn remember_calls(ext: &CFileExtraction) -> Result<(CallNames, SummaryCapacity), ResourceBudgetError> {
        let mut names = CallNames::new();
        for call in &ext.call_sites {
            let local = names.entry(call.func_def_idx).or_default();
            if let CCallKind::DirectIdent(name) = &call.kind {
                local.insert(name.clone());
                local.extend(call.enclosing_call_targets.iter().cloned());
            }
        }
        let mut bytes = SummaryCapacity::default();
        for values in names.values() {
            bytes.add(tree_row::<usize, BTreeSet<String>>())?;
            for name in values {
                bytes.add(name_row())?;
                bytes.text(name)?;
            }
        }
        Ok((names, bytes))
    }

    pub(super) struct TuAdmission<'a> {
        governor: ResourceGovernor,
        names: &'a PartitionCallNames,
        seen: BTreeSet<String>,
        working: AdmissionGuard,
        partition: Option<&'a mut AdmissionGuard>,
    }

    impl<'a> TuAdmission<'a> {
        fn new(
            gov: &mut ResourceGovernor, names: &'a PartitionCallNames,
            partition: Option<&'a mut AdmissionGuard>,
        ) -> Result<Self, ResourceBudgetError> {
            Ok(Self {
                working: admit_working_set(gov, "c-tu-working", &[])?,
                governor: gov.clone(),
                names,
                seen: BTreeSet::new(),
                partition,
            })
        }

        pub(super) fn admit_file(&mut self, ext: &CFileExtraction) -> Result<(), ResourceBudgetError> {
            if self.seen.contains(&ext.rel_path) {
                return Ok(());
            }
            const RESOURCE: &str = "c-tu-working";
            let mut bytes = SummaryCapacity::default();
            bytes.add(name_row())?;
            bytes.text(&ext.rel_path)?;
            for item in &ext.top_level_items {
                match item {
                    CTopLevelItem::FuncDef(idx) => {
                        let def = &ext.func_defs[*idx];
                        bytes.add(tree_row::<String, TuFuncState>())?;
                        bytes.texts([&def.name, &ext.rel_path])?;
                        let identity = ext.symbols[def.symbol_idx].key.to_canonical_string();
                        bytes.text(&identity)?;
                        signature_bytes(&mut bytes, &def.sig)?;
                    }
                    CTopLevelItem::FuncDecl(decl) => {
                        bytes.add(tree_row::<String, TuFuncState>())?;
                        bytes.text(&decl.name)?;
                        signature_bytes(&mut bytes, &decl.sig)?;
                    }
                    CTopLevelItem::NonGuardMacroDef { name, .. }
                    | CTopLevelItem::Undef { name, .. }
                    | CTopLevelItem::OrdinaryShadow { name, .. } => {
                        // Undef may write both the undefined and non-guard tables.
                        bytes.add(2 * name_row())?;
                        bytes.add(mul_work(name.len(), 2, RESOURCE)?)?;
                    }
                    CTopLevelItem::NonGuardConditional { macro_names, decl_names, .. } => {
                        for name in macro_names.iter().chain(decl_names) {
                            bytes.add(name_row())?;
                            bytes.text(name)?;
                        }
                    }
                    CTopLevelItem::Include(inc) => {
                        // Include stack, guard-ownership and current import result.
                        // The suffix lookup borrows inventory paths.
                        bytes.add(tree_row::<String, String>() + size_of::<IrEdge>() + size_of::<UnresolvedReference>())?;
                        include_bytes(&mut bytes, &inc.kind)?;
                    }
                    _ => {}
                }
            }
            bytes.texts(&ext.canonical_include_guard)?;
            self.working.absorb(admit_working_set(&mut self.governor, RESOURCE, &[(1, bytes.bytes())])?);
            self.seen.insert(ext.rel_path.clone());
            Ok(())
        }

        fn reserve(&mut self, bytes: usize, retained: bool) -> Result<(), ResourceBudgetError> {
            if retained {
                self.partition.as_mut().expect("catalog owns retained TU rows")
                    .absorb(admit_partition_index(&mut self.governor, "c-tu-catalog", &[(1, bytes)])?);
            } else {
                self.working.absorb(admit_working_set(&mut self.governor, "c-tu-context", &[(1, bytes)])?);
            }
            Ok(())
        }

        pub(super) fn capture_context(
            &mut self, path: &str, def: usize, state: &TuWalkState<'_>, retained: bool,
        ) -> Result<Option<CapturedCallContext>, ResourceBudgetError> {
            let Some(names) = self.names.get(path).and_then(|f| f.get(&def)) else { return Ok(None) };
            let mut bytes = SummaryCapacity::default();
            for name in names {
                for present in [
                    state.non_guard_macros.contains(name),
                    state.guard_owners.contains_key(name),
                    state.ordinary_shadows.contains(name),
                ] {
                    if present {
                        bytes.add(name_row())?;
                        bytes.text(name)?;
                    }
                }
                if let Some(decl) = state.decl_table.get(name) {
                    bytes.add(tree_row::<String, TuFuncState>())?;
                    bytes.text(name)?;
                    signature_bytes(&mut bytes, &decl.sig)?;
                    if let Some((file, key, _, _)) = &decl.in_tu_def {
                        bytes.texts([file, key])?;
                    }
                }
            }
            self.reserve(bytes.bytes(), retained)?;
            // Every call query uses only the callee and its enclosing call targets.
            Ok(Some(CapturedCallContext {
                tu_tainted: state.tu_tainted,
                only_missing_include_taint: state.only_missing_include_taint,
                non_guard_macros: names.iter().filter(|name| state.non_guard_macros.contains(*name)).cloned().collect(),
                active_guard_macros: names.iter().filter(|name| state.guard_owners.contains_key(*name)).cloned().collect(),
                ordinary_shadows: names.iter().filter(|name| state.ordinary_shadows.contains(*name)).cloned().collect(),
                decl_table: names.iter().filter_map(|name| {
                    state.decl_table.get(name).map(|decl| (name.clone(), decl.clone()))
                }).collect(),
            }))
        }

        pub(super) fn admit_observation(
            &mut self, state: &TuWalkState<'_>, header: &str, defs: usize,
        ) -> Result<(), ResourceBudgetError> {
            let mut bytes = SummaryCapacity::default();
            bytes.add(tree_row::<String, Vec<IncluderHeaderObservation>>())?;
            bytes.add(4 * size_of::<IncluderHeaderObservation>())?;
            bytes.add(header.len())?;
            bytes.add(state.root_file.len())?;
            bytes.add(mul_work(defs, size_of::<Option<CapturedCallContext>>(), "c-tu-catalog")?)?;
            for name in state.decl_table.keys().chain(&state.ordinary_shadows) {
                bytes.add(name_row())?;
                bytes.text(name)?;
            }
            self.reserve(bytes.bytes(), true)
        }

        pub(super) fn admit_candidate(
            &mut self, file: &str, key: &str, def: &CFuncDefInfo,
        ) -> Result<(), ResourceBudgetError> {
            let mut bytes = SummaryCapacity::default();
            bytes.add(tree_row::<String, Vec<GlobalDefCandidate>>())?;
            // The pending root output and final catalog have separate vector slots.
            bytes.add(4 * (size_of::<(String, GlobalDefCandidate)>() + size_of::<GlobalDefCandidate>()))?;
            bytes.add(file.len())?;
            bytes.add(key.len())?;
            bytes.text(&def.name)?;
            signature_bytes(&mut bytes, &def.sig)?;
            self.reserve(bytes.bytes(), true)
        }
    }

    pub(super) fn admit_call_query(
        output: &mut ResolverOutputAdmission, ext: &CFileExtraction, call: &CCallSite,
        candidates: &BTreeMap<String, Vec<GlobalDefCandidate>>,
        observations: Option<&[IncluderHeaderObservation]>,
    ) -> Result<AdmissionGuard, ResourceBudgetError> {
        let mut bytes = SummaryCapacity::default();
        bytes.add(size_of::<IrEdge>() + size_of::<UnresolvedReference>())?;
        bytes.texts([&ext.rel_path, &call.raw_target])?;
        if let CCallKind::DirectIdent(name) = &call.kind {
            if let Some(group) = candidates.get(name) {
                for candidate in group {
                    bytes.add(name_row() + size_of::<String>() + size_of::<&GlobalDefCandidate>())?;
                    bytes.texts([&candidate.file, &candidate.canonical_key])?;
                }
            }
            for observation in observations.into_iter().flatten() {
                bytes.add(name_row())?;
                bytes.text(&observation.includer_root_tu)?;
            }
        }
        output.admit_query("c-call-query", &[(1, bytes.bytes())])
    }

    fn admit_dependency_output(
        ext: &CFileExtraction, calls: &CallNames,
        candidates: &BTreeMap<String, Vec<GlobalDefCandidate>>,
        observations: Option<&[IncluderHeaderObservation]>, gov: &mut ResourceGovernor,
    ) -> Result<AdmissionGuard, ResourceBudgetError> {
        const RESOURCE: &str = "c-dependency-output";
        let mut reservation = admit_working_set(gov, RESOURCE, &[])?;
        let mut names = BTreeSet::new();
        let mut paths = BTreeSet::new();
        for name in calls.values().flatten() {
            if names.contains(name.as_str()) {
                continue;
            }
            // First set borrows distinct names; the resolver may own a waiter key for each.
            reservation.absorb(admit_working_set(gov, RESOURCE, &[(1, name_row() + name.len() + 4)])?);
            names.insert(name.as_str());
            for candidate in candidates.get(name).into_iter().flatten() {
                let path = candidate.file.as_str();
                if !paths.contains(path) && path != ext.rel_path {
                    reservation.absorb(admit_working_set(gov, RESOURCE, &[(1, name_row() + path.len())])?);
                    paths.insert(path);
                }
            }
        }
        if !names.is_empty() {
            for observation in observations.into_iter().flatten() {
                let path = observation.includer_root_tu.as_str();
                if !paths.contains(path) {
                    reservation.absorb(admit_working_set(gov, RESOURCE, &[(1, name_row() + path.len())])?);
                    paths.insert(path);
                }
            }
        }
        Ok(reservation)
    }

    impl CPartitionDriver {
        fn parse(
            &mut self, batch: &SourceBatch<'_>, scratch: &mut RustBatchScratch,
        ) -> Result<CFileExtraction, ResourceBudgetError> {
            let parser = self.parser.get_or_insert_with(|| new_c_parser().expect("embedded C grammar"));
            let ext = extract_c_file_with_syntax(Some(parser), &batch.entry.rel_path, batch.bytes(), |tree| {
                scratch.admit_syntax(tree.root_node(), |node| match node.kind() {
                    "function_definition" =>
                        size_of::<CFuncDefInfo>() + size_of::<CSymbol>() + size_of::<IrNode>() + size_of::<CTopLevelItem>(),
                    "declaration" => size_of::<CFuncDeclInfo>() + size_of::<CTopLevelItem>(),
                    "preproc_include" | "preproc_def" | "preproc_function_def" | "preproc_if"
                    | "preproc_ifdef" | "preproc_call" => size_of::<CTopLevelItem>(),
                    "call_expression" => size_of::<CCallSite>(),
                    "parameter_declaration" => size_of::<CSimpleType>(),
                    "argument_list" => node.named_child_count() * size_of::<CCallArg>(),
                    "identifier" | "type_identifier" => size_of::<String>(),
                    _ => 0,
                }, |kind| matches!(kind, "argument_list" | "field_expression" | "parenthesized_expression"
                    | "pointer_declarator" | "preproc_arg"))
            })?;
            parser.reset();
            Ok(ext)
        }
    }

    impl LanguagePartitionDriver for CPartitionDriver {
        fn kind(&self) -> PartitionKind { PartitionKind::C }

        fn extract_batch(
            &mut self, batch: &SourceBatch<'_>, sink: &mut CompactGraphSink, gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            let mut scratch = batch.rust_scratch(gov)?;
            let mut ext = self.parse(batch, &mut scratch)?;
            if !ext.is_admitted {
                return Ok(());
            }
            let summary = declaration_file(&ext.rel_path, &ext.module_name, &ext.body_fp);
            let file = sink.emit_file(&summary, gov).map_err(compact_error)?;
            for (key, node) in c_declaration_nodes(&ext) {
                sink.emit_node(file, &key, &node, gov).map_err(compact_error)?;
            }
            let (names, name_bytes) = remember_calls(&ext)?;
            self.call_names.insert(ext.rel_path.clone(), names, name_bytes, gov)?;
            ext.call_sites = Vec::new();
            let bytes = export_capacity(&ext)?;
            self.exports.insert(ext.rel_path.clone(), ext, bytes, gov)?;
            Ok(())
        }

        fn resolve_partition(
            &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink,
            deps: &mut DependencySink, gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            let exports = std::mem::take(&mut self.exports);
            let calls = std::mem::take(&mut self.call_names);
            let rejected = &batches.inventory.c_rejected_header_paths;
            let mut header_bytes = SummaryCapacity::default();
            for (name, ext) in exports.entries() {
                if ext.is_header {
                    header_bytes.add(name_row())?;
                    header_bytes.text(name)?;
                }
            }
            let _header_guard = admit_partition_index(gov, "c-admitted-headers", &[(1, header_bytes.bytes())])?;
            let headers = exports.entries().iter().filter(|(_, ext)| ext.is_header)
                .map(|(name, _)| name.clone()).collect();
            let mut catalog = admit_partition_index(gov, "c-tu-catalog", &[])?;
            let mut candidates = BTreeMap::<String, Vec<GlobalDefCandidate>>::new();
            let mut observations = BTreeMap::new();
            for (path, ext) in exports.entries().iter().filter(|(_, ext)| !ext.is_header) {
                let mut admission = Some(TuAdmission::new(gov, calls.entries(), Some(&mut catalog))?);
                let eval = evaluate_tu_for_file(
                    path, ext, exports.entries(), &headers, rejected, Some(&mut observations),
                    false, true, &mut admission,
                )?;
                for (name, candidate) in eval.global_candidates {
                    candidates.entry(name).or_default().push(candidate);
                }
            }
            let kind = self.kind();
            batches.process(kind, gov, |batch, gov| {
                if !exports.entries().contains_key(&batch.entry.rel_path) {
                    return Ok(());
                }
                let mut scratch = batch.rust_scratch(gov)?;
                let ext = self.parse(batch, &mut scratch)?;
                let mut admission = Some(TuAdmission::new(gov, calls.entries(), None)?);
                let _context_slots = admit_working_set(gov, "c-tu-context-slots",
                    &[(ext.func_defs.len(), size_of::<CapturedCallContext>())])?;
                let eval = evaluate_tu_for_file(
                    &ext.rel_path, &ext, exports.entries(), &headers, rejected, None,
                    true, false, &mut admission,
                )?;
                let mut output = ResolverOutputAdmission::new(gov)?;
                let observed = observations.get(&ext.rel_path).map(Vec::as_slice);
                let _dependencies = admit_dependency_output(
                    &ext, &calls.entries()[&ext.rel_path], &candidates, observed, gov,
                )?;
                let resolved = resolve_single_c_file(
                    &ext, &eval, &eval.captured_contexts, &candidates,
                    observed, false, Some(&mut output),
                )?;
                let summary = resolved.file_summary.as_ref().expect("C file summary");
                sink.update_file(summary, gov).map_err(compact_error)?;
                for edge in &resolved.edges {
                    sink.emit_edge(edge, gov).map_err(compact_error)?;
                }
                for unresolved in &resolved.unresolved {
                    sink.emit_unresolved(unresolved, gov).map_err(compact_error)?;
                }
                deps.emit(sink, kind, &ext.rel_path, resolved.deps.iter().map(String::as_str),
                    resolved.waiters.iter().map(String::as_str), false, gov)
            })
        }
    }
}

pub(crate) use compact_driver::CPartitionDriver;

#[cfg(all(test, feature = "compact-test-support"))]
#[test]
fn s3c_c_streaming_projection() {
    let root = tempfile::tempdir().unwrap();
    let sources = BTreeMap::from([
        ("driver.c".to_owned(), b"#include \"a.h\"\nint entry(void) { return wrap(); }\n".to_vec()),
        ("a.h".to_owned(), b"#ifndef A_H\n#define A_H\n#include \"b.h\"\nstatic int value(void) { return 1; }\nstatic int wrap(void) { return value(); }\n#endif\n".to_vec()),
        ("b.h".to_owned(), b"#ifndef B_H\n#define B_H\n#include \"a.h\"\n#endif\n".to_vec()),
        ("other.c".to_owned(), b"#include \"missing.h\"\nint other(void) { return unresolved(); }\n".to_vec()),
        ("external.c".to_owned(), b"int shared(void) { return 2; }\n".to_vec()),
        ("consumer.c".to_owned(), b"int shared(void);\nint consumer(void) { return shared(); }\n".to_vec()),
    ]);
    for (path, bytes) in &sources {
        std::fs::write(root.path().join(path), bytes).unwrap();
    }
    let legacy = crate::workspace_ir::WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &sources, &BTreeMap::new(),
    ).unwrap();
    crate::c_lang::reset_c_thread_parse_stats();
    let opts = crate::scanner::ScanOptions::default();
    let scan = crate::scanner::scan_workspace_inventory_with_options(root.path(), &Default::default(), opts).unwrap();
    let mut governor = crate::resource::ResourceGovernor::new(crate::resource::ResourceBudgetConfig::default());
    let compact = crate::workspace_ir::WorkspaceGraphBuilder::build_compact_for_publish(
        root.path(), &scan, opts.enabled_langs_mask, &mut governor,
    ).unwrap();
    assert_eq!(crate::c_lang::c_thread_parse_stats().file_parse_calls, 12);
    assert_eq!(&compact.to_legacy_graph_ir_for_test().unwrap(), legacy.graph());
    assert!(legacy.graph().edges.iter().any(|edge|
        edge.relation == RelationKind::Calls && edge.provenance.site_file == "consumer.c"));
    drop(compact);
    assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
    for boundary in ["parser-collections", "c-tu-catalog", "c-tu-context", "resolver-output"] {
        let denied = crate::resource::with_test_denial("compact-builder", boundary, 0, || {
            crate::workspace_ir::WorkspaceGraphBuilder::build_compact_for_publish(
                root.path(), &scan, opts.enabled_langs_mask, &mut governor,
            )
        });
        assert!(matches!(denied, Err(crate::publish::PublishError::ResourceBudget(
            ResourceBudgetError::ManagedBudgetExceeded { resource, .. }
        )) if resource == boundary));
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
    }
}
