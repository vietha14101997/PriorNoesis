//! Bounded Phase 2B.5-C: C Graph IR builder, bounded relative include resolution,
//! source-order translation-unit evaluation, effective linkage, function type compatibility,
//! conservative invalidation, and lossless CIRV v1 rkyv cache codec.

use crate::compact_ir::PartitionEdge;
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
use crate::export_index::SummaryLookup;
use crate::partition_driver::{DependencyKeyRows, DependencyKeySet, ResolverOutputAdmission, ResolverVec};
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

#[derive(Debug, Clone, Default)]
struct CContextNames(Vec<String>);

impl CContextNames {
    fn contains(&self, name: &str) -> bool {
        self.0.binary_search_by(|key| key.as_str().cmp(name)).is_ok()
    }
}

#[derive(Debug, Clone, Default)]
struct CContextDecls(Vec<(String, TuFuncState)>);

impl CContextDecls {
    fn get(&self, name: &str) -> Option<&TuFuncState> {
        self.0.binary_search_by(|(key, _)| key.as_str().cmp(name)).ok()
            .map(|index| &self.0[index].1)
    }
}
#[derive(Debug, Clone)]
struct CapturedCallContext {
    tu_tainted: bool,
    only_missing_include_taint: bool,
    non_guard_macros: CContextNames,
    active_guard_macros: CContextNames,
    ordinary_shadows: CContextNames,
    decl_table: CContextDecls,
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
struct PerFileResolution<E = Vec<PartitionEdge>, U = Vec<UnresolvedReference>, D = BTreeSet<String>> {
    nodes: BTreeMap<String, CNodeDto>,
    edges: E,
    unresolved: U,
    file_summary: Option<FileIrSummary>,
    deps: D,
    waiters: D,
}

#[derive(Debug, Clone)]
#[cfg(any(test, feature = "compact-test-support"))]
pub struct CGraphBuilder {
    raw_sources: BTreeMap<String, Vec<u8>>,
    extractions: BTreeMap<String, CFileExtraction>,
    known_rejected_headers: BTreeSet<String>,
    per_file: BTreeMap<String, PerFileResolution>,
    graph: GraphIr,
    rdeps: ReverseDependencyIndex,
}

#[cfg(any(test, feature = "compact-test-support"))]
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
            tu_file_outcomes.insert(file.clone(), eval);
        }

        // Pass 2: Resolve call sites & build PerFileResolution for `target_files`.
        for file in target_files {
            let Some(ext) = self.extractions.get(file) else {
                continue;
            };
            let eval = tu_file_outcomes.remove(file).expect("evaluated TU outcome must exist");
            let obs_for_header = if ext.is_header {
                header_observations.get(file).map(Vec::as_slice)
            } else {
                None
            };
            let res = resolve_single_c_file(
                ext,
                eval,
                &global_candidates,
                obs_for_header,
                true,
                None,
            ).expect("compatibility resolver has no budget admission");
            self.per_file.insert(file.clone(), PerFileResolution {
                nodes: res.nodes,
                edges: res.edges.into_unmetered_rows(),
                unresolved: res.unresolved.into_unmetered_rows(),
                file_summary: res.file_summary,
                deps: res.deps.into_unmetered_keys(),
                waiters: res.waiters.into_unmetered_keys(),
            });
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
                next.nodes.insert(k.clone(), std::sync::Arc::new(node.compact_fields().to_legacy_node(&node.file_path)));
            }
            for e in &res.edges {
                next.edges.insert(std::sync::Arc::new(e.to_legacy_edge()));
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
            out.push(encode_cache_row(rel_path, ext, res, &self.known_rejected_headers)?);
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
        validate_c_cache_headers(entries.iter().copied())?;

        let mut expected_rejected_headers: Option<BTreeSet<String>> = None;

        for entry in entries {
            let (ext, res) = decode_verified_c_file(
                entry, max_blob_bytes, max_total_bytes, decoded_acc, &mut expected_rejected_headers,
            )?;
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
        let body = crate::ir_cache::encode_rkyv(dto).unwrap();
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
    norm_raw: &str,
    suffix_matches: impl Iterator<Item = String>,
    resolved_rel: Option<&str>,
    admitted_headers: &BTreeSet<String>,
    known_rejected_headers: &BTreeSet<String>,
) -> IncludeResolve {
    let mut suffix_matches: Vec<String> = suffix_matches.collect();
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
        IncludeResolve::Missing(resolved_rel.unwrap_or(norm_raw).to_string())
    }
}

struct TuFileEvalOutcome {
    import_edges: ResolverVec<PartitionEdge>,
    import_unresolved: ResolverVec<UnresolvedReference>,
    deps: DependencyKeySet,
    waiters: DependencyKeySet,
    captured_contexts: Vec<CapturedCallContext>,
    global_candidates: Vec<(String, GlobalDefCandidate)>,
    final_tu_tainted: bool,
}

struct TuWalkState<'a> {
    root_file: &'a str,
    root_is_header: bool,
    root_ext: &'a CFileExtraction,
    extractions: &'a dyn SummaryLookup<CFileExtraction>,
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
    extractions: &dyn SummaryLookup<CFileExtraction>,
    admitted_headers: &BTreeSet<String>,
    known_rejected_headers: &BTreeSet<String>,
    mut header_observations: Option<&mut BTreeMap<String, Vec<IncluderHeaderObservation>>>,
    capture_root: bool,
    collect_candidates: bool,
    admission: &mut Option<compact_driver::TuAdmission<'_>>,
) -> Result<TuFileEvalOutcome, ResourceBudgetError> {
    if let Some(admission) = admission {
        admission.admit_file(root_ext)?;
    }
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

    let mut governor = admission.as_ref().map(|admission| admission.governor().clone());
    let mut import_edges = ResolverVec::new(governor.as_mut(), "resolver-edges")?;
    let mut import_unresolved = ResolverVec::new(governor.as_mut(), "resolver-unresolved")?;
    let mut deps = DependencyKeySet::new(governor.as_mut(), "resolver-dependency-files")?;
    let mut waiters = DependencyKeySet::new(governor.as_mut(), "resolver-dependency-waiters")?;
    let mut captured_contexts = vec![
        CapturedCallContext {
            tu_tainted: true,
            only_missing_include_taint: false,
            non_guard_macros: CContextNames::default(),
            active_guard_macros: CContextNames::default(),
            ordinary_shadows: CContextNames::default(),
            decl_table: CContextDecls::default(),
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
        non_guard_macros: CContextNames(state.non_guard_macros.iter().cloned().collect()),
        active_guard_macros: CContextNames(state.guard_owners.keys().cloned().collect()),
        ordinary_shadows: CContextNames(state.ordinary_shadows.iter().cloned().collect()),
        decl_table: CContextDecls(state.decl_table.iter().map(|(key, value)| (key.clone(), value.clone())).collect()),
    }
}

fn walk_file_items(
    cur_file: &str,
    cur_ext: &CFileExtraction,
    is_root: bool,
    state: &mut TuWalkState<'_>,
    import_edges: &mut ResolverVec<PartitionEdge>,
    import_unresolved: &mut ResolverVec<UnresolvedReference>,
    deps: &mut DependencyKeySet,
    waiters: &mut DependencyKeySet,
    captured_contexts: &mut [CapturedCallContext],
    global_candidates: &mut Vec<(String, GlobalDefCandidate)>,
    header_observations: &mut Option<&mut BTreeMap<String, Vec<IncluderHeaderObservation>>>,
    collect_candidates: bool,
    admission: &mut Option<compact_driver::TuAdmission<'_>>,
) -> Result<(), ResourceBudgetError> {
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
                        import_unresolved.try_push(UnresolvedReference {
                            file: cur_file.to_string(),
                            enclosing_symbol: None,
                            line: inc.line,
                            kind: UnresolvedRefKind::Import,
                            raw_target: raw,
                            reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                        })?;
                    }
                    continue;
                }
                match &inc.kind {
                    CIncludeKind::Quoted { raw, resolved_rel } => {
                        let mut governor = admission.as_ref().map(|owner| owner.governor().clone());
                        const RESOURCE: &str = "c-tu-quoted-include";
                        let mut lookup_owner = governor.as_mut().map(|governor| {
                            // Normalization, suffix, and one import or diagnostic in flight.
                            crate::partition_driver::admit_working_set(governor, RESOURCE, &[
                                (5, raw.len()), (3, cur_file.len()), (1, state.root_file.len()),
                                (3, resolved_rel.as_ref().map_or(0, String::len)), (1, 256),
                            ])
                        }).transpose()?;
                        let norm_raw = normalize_cc_rel_path(raw);
                        let suffix = format!("/{norm_raw}");
                        let matches = state.admitted_headers
                            .iter()
                            .chain(state.known_rejected_headers.iter())
                            .filter(|path| path.as_str() == norm_raw || path.ends_with(&suffix));
                        if let Some(owner) = &mut lookup_owner {
                            let mut bytes = crate::export_index::SummaryCapacity::default();
                            // The suffix list and competing list can coexist with the final
                            // vector during its growth. Paths move from the competing list.
                            bytes.add(16 * std::mem::size_of::<String>())?;
                            for path in matches.clone() {
                                bytes.add(12 * std::mem::size_of::<String>())?;
                                bytes.add(crate::partition_driver::mul_work(2, path.len(), RESOURCE)?)?;
                            }
                            owner.absorb(crate::partition_driver::admit_working_set(
                                governor.as_mut().expect("include stage has a governor"),
                                RESOURCE, &[(1, bytes.bytes())],
                            )?);
                        }
                        match resolve_quoted_include(
                            &norm_raw,
                            matches.cloned(),
                            resolved_rel.as_deref(),
                            state.admitted_headers,
                            state.known_rejected_headers,
                        ) {
                            IncludeResolve::Resolved(target_hdr) => {
                                if is_root {
                                    deps.record(&[&target_hdr])?;
                                    import_edges.try_push(PartitionEdge::new(
                                        c_module_canonical_key(cur_file),
                                        c_module_canonical_key(&target_hdr),
                                        RelationKind::ImportsFrom,
                                        EdgeProvenanceKind::RelativeImportModule,
                                        cur_file,
                                        inc.line,
                                        vec![format!("#include \"{raw}\"")],
                                    ))?;
                                }
                                if state.active_stack.contains(&target_hdr) {
                                    state.mark_non_include_taint();
                                    mark_active_ancestors_suppressed(state, header_observations);
                                    let owner_file = state
                                        .active_stack
                                        .first()
                                        .cloned()
                                        .unwrap_or_else(|| cur_file.to_string());
                                    import_unresolved.try_push(UnresolvedReference {
                                        file: owner_file,
                                        enclosing_symbol: None,
                                        line: inc.line,
                                        kind: UnresolvedRefKind::Import,
                                        raw_target: raw.clone(),
                                        reason: UnresolvedRefReason::ReExportCycle,
                                    })?;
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
                                        if let Some(admission) = admission {
                                            admission.admit_file(h_ext)?;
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
                                    } else if let Some(admission) = admission {
                                        admission.admit_file(h_ext)?;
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
                                    waiters.record(&["inc:", &rt])?;
                                    import_unresolved.try_push(UnresolvedReference {
                                        file: cur_file.to_string(),
                                        enclosing_symbol: None,
                                        line: inc.line,
                                        kind: UnresolvedRefKind::Import,
                                        raw_target: raw.clone(),
                                        reason: UnresolvedRefReason::UnsupportedBuildConfig {
                                            detail: "included header excluded by H1-strict C dialect admission".to_string(),
                                        },
                                    })?;
                                }
                            }
                            IncludeResolve::Ambiguous(cands) => {
                                state.mark_non_include_taint();
                                mark_active_ancestors_suppressed(state, header_observations);
                                if is_root {
                                    for c in &cands {
                                        if state.admitted_headers.contains(c) {
                                            deps.record(&[&c])?;
                                        } else {
                                            waiters.record(&["inc:", &c])?;
                                        }
                                    }
                                    import_unresolved.try_push(UnresolvedReference {
                                        file: cur_file.to_string(),
                                        enclosing_symbol: None,
                                        line: inc.line,
                                        kind: UnresolvedRefKind::Import,
                                        raw_target: raw.clone(),
                                        reason: UnresolvedRefReason::AmbiguousTarget {
                                            candidates: cands,
                                        },
                                    })?;
                                }
                            }
                            IncludeResolve::NonRelativeSearchPath(cand) => {
                                state.mark_missing_include_taint();
                                if is_root {
                                    deps.record(&[&cand])?;
                                    if let Some(rt) = resolved_rel {
                                        waiters.record(&["inc:", &rt])?;
                                    }
                                    import_unresolved.try_push(UnresolvedReference {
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
                                    })?;
                                }
                            }
                            IncludeResolve::NonRelativeRejectedSearchPath(cand) => {
                                state.mark_non_include_taint();
                                mark_active_ancestors_suppressed(state, header_observations);
                                if is_root {
                                    waiters.record(&["inc:", &cand])?;
                                    if let Some(rt) = resolved_rel {
                                        waiters.record(&["inc:", &rt])?;
                                    }
                                    import_unresolved.try_push(UnresolvedReference {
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
                                    })?;
                                }
                            }
                            IncludeResolve::Missing(wait_target) => {
                                state.mark_missing_include_taint();
                                if is_root {
                                    waiters.record(&["inc:", &wait_target])?;
                                    import_unresolved.try_push(UnresolvedReference {
                                        file: cur_file.to_string(),
                                        enclosing_symbol: None,
                                        line: inc.line,
                                        kind: UnresolvedRefKind::Import,
                                        raw_target: raw.clone(),
                                        reason: UnresolvedRefReason::ExternalOrMissingModule,
                                    })?;
                                }
                            }
                        }
                    }
                    CIncludeKind::AngleBracket { raw } => {
                        state.mark_missing_include_taint();
                        if is_root {
                            import_unresolved.try_push(UnresolvedReference {
                                file: cur_file.to_string(),
                                enclosing_symbol: None,
                                line: inc.line,
                                kind: UnresolvedRefKind::Import,
                                raw_target: raw.clone(),
                                reason: UnresolvedRefReason::ExternalOrMissingModule,
                            })?;
                        }
                    }
                    CIncludeKind::MacroGenerated { raw } => {
                        state.mark_non_include_taint();
                        if is_root {
                            import_unresolved.try_push(UnresolvedReference {
                                file: cur_file.to_string(),
                                enclosing_symbol: None,
                                line: inc.line,
                                kind: UnresolvedRefKind::Import,
                                raw_target: raw.clone(),
                                reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                            })?;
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

fn c_declaration_nodes(ext: &CFileExtraction) -> BTreeMap<String, CNodeDto> {
    c_declaration_rows(ext).map(|node| (node.canonical_key.clone(), node)).collect()
}

fn c_node_fields<'a>(
    ext: &'a CFileExtraction,
    key: &'a str,
    symbol: Option<&'a crate::c_lang::CSymbol>,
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
            qualified_name: "<module>",
            kind: "module",
            start_line: 1,
            end_line: 1,
            identity_kind: NodeIdentityKind::Module,
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: false,
            ast_v2_fp: None,
            resolution_fp: &ext.resolution_fp,
            docstring: None,
        }
    }
}

fn c_declaration_rows<'a>(ext: &'a CFileExtraction) -> impl Iterator<Item = CNodeDto> + 'a {
    let path = &ext.rel_path;
    std::iter::once(None)
        .chain(ext.symbols.iter().map(Some))
        .map(move |symbol| {
            let key = symbol.map(|symbol| symbol.key.to_canonical_string())
                .unwrap_or_else(|| format!("{path}::<module>#module"));
            let fingerprint = symbol.and_then(|symbol| symbol.fingerprint.as_ref())
                .map(|value| value.as_storage_string());
            let fields = c_node_fields(ext, &key, symbol, fingerprint.as_deref());
            CNodeDto {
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

type CompactCResolution = PerFileResolution<ResolverVec<PartitionEdge>, ResolverVec<UnresolvedReference>, DependencyKeySet>;

fn resolve_single_c_file(
    ext: &CFileExtraction,
    eval: TuFileEvalOutcome,
    global_candidates: &BTreeMap<String, Vec<GlobalDefCandidate>>,
    header_observations: Option<&[IncluderHeaderObservation]>,
    emit_declarations: bool,
    mut output: Option<&mut ResolverOutputAdmission>,
) -> Result<CompactCResolution, ResourceBudgetError> {
    let TuFileEvalOutcome {
        import_edges, import_unresolved, deps, waiters,
        captured_contexts, final_tu_tainted, ..
    } = eval;
    let mut res = PerFileResolution {
        deps, waiters,
        edges: import_edges,
        unresolved: import_unresolved,
        nodes: BTreeMap::new(),
        file_summary: None,
    };

    if emit_declarations {
        res.nodes = c_declaration_nodes(ext);
    }

    for cs in &ext.call_sites {
        let fdef = &ext.func_defs[cs.func_def_idx];
        let enc_ck = ext.symbols[cs.enclosing_symbol_idx]
            .key
            .to_canonical_string();
        let ctx = &captured_contexts[cs.func_def_idx];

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
        )?;

    }

    res.unresolved.sort_and_dedup();
    let completeness = if final_tu_tainted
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
    res: &mut CompactCResolution,
) -> Result<(), ResourceBudgetError> {
    let push_unres = |res: &mut CompactCResolution, reason: UnresolvedRefReason| {
        res.unresolved.try_push(UnresolvedReference {
            file: ext.rel_path.clone(),
            enclosing_symbol: Some(enc_ck.to_string()),
            line: cs.line,
            kind: UnresolvedRefKind::Call,
            raw_target: cs.raw_target.clone(),
            reason,
        })
    };

    if cs.has_parse_error || fdef.has_parse_error {
        push_unres(res, UnresolvedRefReason::ParseErrorInSite)?;
        return Ok(());
    }
    if fdef.is_conditional || cs.has_prior_body_preproc_hazard || cs.has_generic_in_expr {
        push_unres(res, UnresolvedRefReason::MacroOrCfgUnsupported)?;
        return Ok(());
    }

    let callee = match &cs.kind {
        CCallKind::DynamicIndirect(_) => {
            push_unres(res, UnresolvedRefReason::DynamicCallee)?;
            return Ok(());
        }
        CCallKind::DirectIdent(name) => name.as_str(),
    };

    if cs.shadowed_by_local || ctx.ordinary_shadows.contains(callee) {
        push_unres(res, UnresolvedRefReason::DynamicCallee)?;
        return Ok(());
    }
    if cs.shadowed_by_block_func_decl {
        push_unres(
            res,
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "block-scope function declaration unsupported".to_string(),
            },
        )?;
        return Ok(());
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
        push_unres(res, reason)?;
        return Ok(());
    }

    // C-C18 / C-R03-R: Calls nested inside arguments of an undeclared or macro invocation cannot be proven.
    for outer in &cs.enclosing_call_targets {
        if ctx.non_guard_macros.contains(outer)
            || ctx.active_guard_macros.contains(outer)
            || ctx.decl_table.get(outer).is_none()
        {
            push_unres(res, UnresolvedRefReason::MacroOrCfgUnsupported)?;
            return Ok(());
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
            )?;
            return Ok(());
        };
        if obs_list.is_empty() {
            push_unres(
                res,
                UnresolvedRefReason::UnsupportedBuildConfig {
                    detail: "header-originating call lacks supporting C translation unit includer"
                        .to_string(),
                },
            )?;
            return Ok(());
        }
        let standalone_decl = ctx.decl_table.get(callee);
        for obs in obs_list {
            if obs.includer_root_tu != ext.rel_path {
                res.deps.record(&[&obs.includer_root_tu])?;
            }
            if obs.entry_tainted
                || obs.exit_tainted
                || obs.suppressed_or_skipped
                || obs.prior_non_guard_macros_nonempty
                || obs.prior_decl_names.contains(callee)
                || obs.prior_shadow_names.contains(callee)
            {
                push_unres(res, UnresolvedRefReason::MacroOrCfgUnsupported)?;
                return Ok(());
            }
            let Some(Some(inc_ctx)) = obs.observed_func_contexts.get(cs.func_def_idx) else {
                push_unres(res, UnresolvedRefReason::MacroOrCfgUnsupported)?;
                return Ok(());
            };
            if inc_ctx.tu_tainted
                || inc_ctx.non_guard_macros.contains(callee)
                || inc_ctx.active_guard_macros.contains(callee)
                || inc_ctx.ordinary_shadows.contains(callee)
                || inc_ctx.decl_table.get(callee) != standalone_decl
            {
                push_unres(res, UnresolvedRefReason::MacroOrCfgUnsupported)?;
                return Ok(());
            }
        }
    }

    let Some(decl) = ctx.decl_table.get(callee) else {
        push_unres(res, UnresolvedRefReason::UnboundName)?;
        return Ok(());
    };

    match decl.effective_linkage {
        EffectiveLinkage::UnsupportedInline => {
            push_unres(
                res,
                UnresolvedRefReason::UnsupportedBuildConfig {
                    detail: "bare inline / extern inline linkage unsupported".to_string(),
                },
            )?;
            return Ok(());
        }
        EffectiveLinkage::UnsupportedOrConflicting => {
            push_unres(
                res,
                UnresolvedRefReason::UnsupportedBuildConfig {
                    detail: "conflicting or unsupported declaration linkage/attributes".to_string(),
                },
            )?;
            return Ok(());
        }
        EffectiveLinkage::UncertainTainted => {
            push_unres(res, UnresolvedRefReason::MacroOrCfgUnsupported)?;
            return Ok(());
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
                res.waiters.record(&["sym:", callee])?;
                if let Some(cands) = global_candidates.get(callee) {
                    for c in cands {
                        if c.file != ext.rel_path {
                            res.deps.record(&[&c.file])?;
                        }
                    }
                }
            }
            push_unres(
                res,
                UnresolvedRefReason::UnsupportedBuildConfig {
                    detail: reason.clone(),
                },
            )?;
            return Ok(());
        }
    };

    if is_variadic {
        push_unres(
            res,
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "variadic function calls unsupported".to_string(),
            },
        )?;
        return Ok(());
    }

    if cs.args.len() != decl_params.len() {
        push_unres(res, UnresolvedRefReason::SymbolNotFoundInModule)?;
        return Ok(());
    }

    // D-CR01 (R01-A): Require positively established argument compatibility for every argument.
    let all_args_compatible = cs
        .args
        .iter()
        .zip(decl_params.iter())
        .all(|(arg, param)| c_call_arg_matches_param(arg, param));
    if !all_args_compatible {
        if decl.effective_linkage == EffectiveLinkage::External {
            res.waiters.record(&["sym:", callee])?;
            if let Some(cands) = global_candidates.get(callee) {
                for c in cands {
                    if c.file != ext.rel_path {
                        res.deps.record(&[&c.file])?;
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
        )?;
        return Ok(());
    }

    match decl.effective_linkage {
        EffectiveLinkage::Internal | EffectiveLinkage::StaticInline => {
            let Some((def_file, def_ck, is_durable, clean)) = &decl.in_tu_def else {
                push_unres(res, UnresolvedRefReason::SymbolNotFoundInModule)?;
                return Ok(());
            };
            if !*is_durable {
                push_unres(
                    res,
                    UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                        candidates: vec![def_ck.clone()],
                    },
                )?;
                return Ok(());
            }
            if !*clean {
                push_unres(res, UnresolvedRefReason::ParseErrorInSite)?;
                return Ok(());
            }
            if def_file != &ext.rel_path {
                res.deps.record(&[&def_file])?;
            }
            let prov_kind = if def_file == &ext.rel_path {
                EdgeProvenanceKind::LexicalDirectCall
            } else {
                EdgeProvenanceKind::ImportedDirectCall
            };
            res.edges.try_push(PartitionEdge::new(
                enc_ck,
                def_ck.clone(),
                RelationKind::Calls,
                prov_kind,
                &ext.rel_path,
                cs.line,
                vec![format!("{callee}()")],
            ))?;
        }
        EffectiveLinkage::External => {
            let Some(cands) = global_candidates.get(callee) else {
                res.waiters.record(&["sym:", callee])?;
                push_unres(res, UnresolvedRefReason::ExternalOrMissingModule)?;
                return Ok(());
            };
            for c in cands {
                if c.file != ext.rel_path {
                    res.deps.record(&[&c.file])?;
                }
            }
            if cands.len() > 1 {
                let mut cand_keys: Vec<String> =
                    cands.iter().map(|c| c.canonical_key.clone()).collect();
                cand_keys.sort();
                cand_keys.dedup();
                if cand_keys.len() == 1 {
                    res.waiters.record(&["sym:", callee])?;
                    push_unres(
                        res,
                        UnresolvedRefReason::UnsupportedBuildConfig {
                            detail: "header-included definition appears across multiple translation units"
                                .to_string(),
                        },
                    )?;
                } else {
                    push_unres(
                        res,
                        UnresolvedRefReason::AmbiguousTarget {
                            candidates: cand_keys,
                        },
                    )?;
                }
                return Ok(());
            }
            let cand = &cands[0];
            if cand.from_included_header {
                res.waiters.record(&["sym:", callee])?;
                push_unres(
                    res,
                    UnresolvedRefReason::UnsupportedBuildConfig {
                        detail: "provider definition only visible from included header".to_string(),
                    },
                )?;
                return Ok(());
            }
            if !cand.is_durable {
                res.waiters.record(&["sym:", callee])?;
                push_unres(
                    res,
                    UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                        candidates: vec![cand.canonical_key.clone()],
                    },
                )?;
                return Ok(());
            }
            if !cand.is_positively_eligible() {
                res.waiters.record(&["sym:", callee])?;
                let reason = if cand.has_parse_error {
                    UnresolvedRefReason::ParseErrorInSite
                } else if cand.is_conditional || !cand.provider_tu_complete {
                    UnresolvedRefReason::MacroOrCfgUnsupported
                } else {
                    UnresolvedRefReason::UnsupportedBuildConfig {
                        detail: "provider definition ineligible".to_string(),
                    }
                };
                push_unres(res, reason)?;
                return Ok(());
            }
            if cand.sig != decl.sig {
                // C-C15: Positive function type compatibility check failed.
                res.waiters.record(&["sym:", callee])?;
                push_unres(res, UnresolvedRefReason::SymbolNotFoundInModule)?;
                return Ok(());
            }
            let prov_kind = if cand.file == ext.rel_path {
                EdgeProvenanceKind::LexicalDirectCall
            } else {
                EdgeProvenanceKind::ImportedDirectCall
            };
            res.edges.try_push(PartitionEdge::new(
                enc_ck,
                cand.canonical_key.clone(),
                RelationKind::Calls,
                prov_kind,
                &ext.rel_path,
                cs.line,
                vec![format!("{callee}()")],
            ))?;
        }
        _ => {}
    }
    Ok(())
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
#[cfg(any(test, feature = "compact-test-support"))]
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

#[derive(Eq, PartialEq, Clone, Debug, Archive, RkyvSerialize, RkyvDeserialize)]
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

impl CNodeDto {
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

use crate::c_lang::{
    ArchivedCCallArg, ArchivedCCallKind, ArchivedCCallSite, ArchivedCFuncDeclInfo, ArchivedCFuncDefInfo,
    ArchivedCIncludeKind, ArchivedCIncludeSite, ArchivedCSigStatus, ArchivedCSimpleType, ArchivedCTopLevelItem,
};

crate::ir_cache::decode_heap_inline!(CSimpleBaseType, CStorageSpec);
crate::ir_cache::decode_heap_struct! {
    CFileExtractDto => ArchivedCFileExtractDto {
        rel_path, module_name, admission_rule_ver, is_header, is_admitted, parse_status, parse_error_count,
        has_top_level_parse_error, has_unsupported_lexing, has_pragma_once, canonical_include_guard, symbols,
        func_defs, top_level_items, call_sites, referenced_idents, body_fp, provider_fp, resolution_fp,
    };
    CSymbolDto => ArchivedCSymbolDto {
        canonical_key, name, qualified_name, kind, start_line, end_line, header_start_byte, decl_start_byte,
        decl_end_byte, stmt_end_byte, name_start_byte, name_end_byte, is_durable, has_parse_error, fingerprint_str,
        is_conditional,
    };
    CSimpleType => ArchivedCSimpleType { base, base_const, base_volatile, ptr_quals };
    CIncludeSite => ArchivedCIncludeSite { kind, line, start_byte, is_conditional };
    CFuncDeclInfo => ArchivedCFuncDeclInfo {
        name, storage, sig, has_unsupported_attr, line, start_byte, is_conditional, has_parse_error,
    };
    CFuncDefInfo => ArchivedCFuncDefInfo {
        symbol_idx, name, storage, sig, has_unsupported_attr, start_byte, end_byte, line, is_conditional,
        has_parse_error, has_body_preproc_hazard,
    };
    CCallSite => ArchivedCCallSite {
        func_def_idx, enclosing_symbol_idx, kind, raw_target, arg_count, args, line, byte_offset, shadowed_by_local,
        shadowed_by_block_func_decl, has_prior_body_preproc_hazard, has_generic_in_expr, has_parse_error,
        enclosing_call_targets,
    };
    CFileResolvedDto => ArchivedCFileResolvedDto {
        nodes, edges, unresolved, rel_path, module_name, content_blake3, body_fp, resolution_fp, complete,
        parse_status, parse_error_count, unresolved_count, module_deps, waiters, known_rejected_headers,
    };
    CNodeDto => ArchivedCNodeDto {
        canonical_key, file_path, module_name, name, qualified_name, kind, start_line, end_line, is_module,
        is_durable, has_parse_error, ast_v2_fp, resolution_fp,
    };
    CEdgeDto => ArchivedCEdgeDto { src, dst, relation, confidence, prov_kind, site_file, site_line, evidence };
    CUnresDto => ArchivedCUnresDto {
        file, enclosing_symbol, line, kind, raw_target, reason_tag, reason_text, candidates,
    };
}
crate::ir_cache::decode_heap_enum! {
    CSigStatus => ArchivedCSigStatus {
        Supported { ret: CSimpleType, params: Vec<CSimpleType>, is_variadic: bool },
        Unsupported { reason: String },
    }
}
crate::ir_cache::decode_heap_enum! {
    CIncludeKind => ArchivedCIncludeKind {
        Quoted { raw: String, resolved_rel: Option<String> },
        AngleBracket { raw: String },
        MacroGenerated { raw: String },
    }
}
crate::ir_cache::decode_heap_enum! {
    CTopLevelItem => ArchivedCTopLevelItem {
        Include(site: CIncludeSite),
        NonGuardMacroDef { name: String, is_function_like: bool, line: u32, start_byte: usize },
        Undef { name: String, line: u32, start_byte: usize },
        UnknownDirective { raw: String, line: u32, start_byte: usize },
        NonGuardConditional { start_byte: usize, end_byte: usize, line: u32, macro_names: Vec<String>, decl_names: Vec<String> },
        FuncDecl(decl: CFuncDeclInfo),
        FuncDef(index: usize),
        OrdinaryShadow { name: String, start_byte: usize },
        UnsupportedTopLevel { line: u32, start_byte: usize },
    }
}
crate::ir_cache::decode_heap_enum! {
    CCallKind => ArchivedCCallKind { DirectIdent(name: String), DynamicIndirect(raw: String) }
}
crate::ir_cache::decode_heap_enum! {
    CCallArg => ArchivedCCallArg { ExactScalarType(ty: CSimpleType), OrdinaryStringLiteral, Unsupported }
}

/// Owned bytes `into_extraction` allocates beyond the consumed DTO: the
/// symbol vector, each parsed `SymbolKey` (substrings of the canonical key)
/// and fingerprint parsing (`lang` or legacy text, hash text, 16 bytes).
fn c_parsed_conversion_bytes(
    archived: &ArchivedCFileExtractDto, acc: &mut crate::ir_cache::DecodeBytes,
) -> Result<(), crate::resource::ResourceBudgetError> {
    acc.rows::<CSymbol>(archived.symbols.len())?;
    for symbol in archived.symbols.iter() {
        acc.text(&symbol.canonical_key)?;
        if let Some(fp) = symbol.fingerprint_str.as_ref() {
            acc.add(fp.len())?;
            acc.add(32 + 16)?;
        }
    }
    Ok(())
}

/// Owned bytes `decode_c_resolved_v2` and the caller's rejected-header set
/// allocate beyond the consumed DTO: the node map with cloned keys, the edge
/// and unresolved vectors, capability labels, and the dependency, waiter and
/// rejected-header sets.
fn c_resolved_conversion_bytes(
    archived: &ArchivedCFileResolvedDto, acc: &mut crate::ir_cache::DecodeBytes,
) -> Result<(), crate::resource::ResourceBudgetError> {
    acc.collect_tree::<String, CNodeDto>(archived.nodes.len())?;
    archived.nodes.iter().try_for_each(|node| acc.text(&node.canonical_key))?;
    acc.rows::<PartitionEdge>(archived.edges.len())?;
    acc.rows::<UnresolvedReference>(archived.unresolved.len())?;
    acc.add("c".len() + "ast_v2_local".len() + "c_ast_v2_cross_file".len())?;
    acc.collect_tree::<String, ()>(archived.module_deps.len())?;
    acc.collect_tree::<String, ()>(archived.waiters.len())?;
    acc.collect_tree::<String, ()>(archived.known_rejected_headers.len())
}

fn decode_c_parsed_admitted(
    bytes: &[u8], max_blob_bytes: usize, max_total_bytes: usize, decoded_acc: &mut usize,
    gov: &mut crate::resource::ResourceGovernor, source: bool,
) -> Result<(CFileExtraction, crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    let body = validate_c_header(bytes)?;
    crate::ir_cache::decode_rkyv_admitted::<CFileExtractDto, _, _>(
        body, max_blob_bytes, max_total_bytes, decoded_acc, gov, "c-cached-parsed", source,
        c_parsed_conversion_bytes, CFileExtractDto::into_extraction,
    )
}

fn decode_c_resolved_admitted(
    bytes: &[u8], max_blob_bytes: usize, max_total_bytes: usize, decoded_acc: &mut usize,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<((PerFileResolution, Vec<String>), crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    let body = validate_c_header(bytes)?;
    crate::ir_cache::decode_rkyv_admitted::<CFileResolvedDto, _, _>(
        body, max_blob_bytes, max_total_bytes, decoded_acc, gov, "c-cached-resolution", false,
        c_resolved_conversion_bytes, c_resolution_from_dto,
    )
}

/// Heap of a retained rejected-header set; the resolved decode admits it.
fn c_rejected_heap(set: &BTreeSet<String>) -> Result<usize, crate::resource::ResourceBudgetError> {
    let mut bytes = crate::ir_cache::DecodeBytes::default();
    bytes.tree::<String, ()>(set.len())?;
    set.iter().try_for_each(|path| bytes.add(path.capacity()))?;
    Ok(bytes.bytes())
}

/// Temporaries of the C fingerprint checks: one canonical key spelling at a
/// time and two fingerprint hex strings.
fn c_validation_bytes(ext: &CFileExtraction) -> Result<usize, crate::resource::ResourceBudgetError> {
    let mut longest = 0usize;
    for symbol in &ext.symbols {
        let len = symbol.key.canonical_parts().iter().try_fold(0usize, |n, part| {
            crate::partition_driver::add_work(n, part.len(), "c-cached-validation")
        })?;
        longest = longest.max(len);
    }
    crate::partition_driver::add_work(longest, 2 * 64, "c-cached-validation")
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

type CacheBudget<'g> = crate::ir_cache::CacheEncodeBudget<'g>;
type CacheBudgetResult<T> = Result<T, crate::ir_cache::CompactCacheLoadError>;
use crate::ir_cache::BudgetClone;
use crate::c_lang::CIncludeSite;

crate::ir_cache::budget_clone_copy!(CStorageSpec, CSimpleBaseType);
crate::ir_cache::budget_clone_struct!(CSimpleType { base, base_const, base_volatile, ptr_quals });
crate::ir_cache::budget_clone_struct!(CFuncDefInfo {
    symbol_idx, name, storage, sig, has_unsupported_attr, start_byte, end_byte, line, is_conditional,
    has_parse_error, has_body_preproc_hazard,
});
crate::ir_cache::budget_clone_struct!(CFuncDeclInfo {
    name, storage, sig, has_unsupported_attr, line, start_byte, is_conditional, has_parse_error,
});
crate::ir_cache::budget_clone_struct!(CIncludeSite { kind, line, start_byte, is_conditional });
crate::ir_cache::budget_clone_struct!(CCallSite {
    func_def_idx, enclosing_symbol_idx, kind, raw_target, arg_count, args, line, byte_offset,
    shadowed_by_local, shadowed_by_block_func_decl, has_prior_body_preproc_hazard, has_generic_in_expr,
    has_parse_error, enclosing_call_targets,
});

impl BudgetClone for CSigStatus {
    fn budget_clone(&self, b: &mut CacheBudget<'_>) -> CacheBudgetResult<Self> {
        Ok(match self {
            Self::Supported { ret, params, is_variadic } => Self::Supported {
                ret: ret.budget_clone(b)?,
                params: params.budget_clone(b)?,
                is_variadic: *is_variadic,
            },
            Self::Unsupported { reason } => Self::Unsupported { reason: reason.budget_clone(b)? },
        })
    }
}

impl BudgetClone for CIncludeKind {
    fn budget_clone(&self, b: &mut CacheBudget<'_>) -> CacheBudgetResult<Self> {
        Ok(match self {
            Self::Quoted { raw, resolved_rel } => Self::Quoted {
                raw: raw.budget_clone(b)?,
                resolved_rel: resolved_rel.budget_clone(b)?,
            },
            Self::AngleBracket { raw } => Self::AngleBracket { raw: raw.budget_clone(b)? },
            Self::MacroGenerated { raw } => Self::MacroGenerated { raw: raw.budget_clone(b)? },
        })
    }
}

impl BudgetClone for CTopLevelItem {
    fn budget_clone(&self, b: &mut CacheBudget<'_>) -> CacheBudgetResult<Self> {
        Ok(match self {
            Self::Include(site) => Self::Include(site.budget_clone(b)?),
            Self::NonGuardMacroDef { name, is_function_like, line, start_byte } => Self::NonGuardMacroDef {
                name: name.budget_clone(b)?,
                is_function_like: *is_function_like,
                line: *line,
                start_byte: *start_byte,
            },
            Self::Undef { name, line, start_byte } => Self::Undef {
                name: name.budget_clone(b)?,
                line: *line,
                start_byte: *start_byte,
            },
            Self::UnknownDirective { raw, line, start_byte } => Self::UnknownDirective {
                raw: raw.budget_clone(b)?,
                line: *line,
                start_byte: *start_byte,
            },
            Self::NonGuardConditional { start_byte, end_byte, line, macro_names, decl_names } => {
                Self::NonGuardConditional {
                    start_byte: *start_byte,
                    end_byte: *end_byte,
                    line: *line,
                    macro_names: macro_names.budget_clone(b)?,
                    decl_names: decl_names.budget_clone(b)?,
                }
            }
            Self::FuncDecl(info) => Self::FuncDecl(info.budget_clone(b)?),
            Self::FuncDef(index) => Self::FuncDef(*index),
            Self::OrdinaryShadow { name, start_byte } => Self::OrdinaryShadow {
                name: name.budget_clone(b)?,
                start_byte: *start_byte,
            },
            Self::UnsupportedTopLevel { line, start_byte } => Self::UnsupportedTopLevel {
                line: *line,
                start_byte: *start_byte,
            },
        })
    }
}

impl BudgetClone for CCallKind {
    fn budget_clone(&self, b: &mut CacheBudget<'_>) -> CacheBudgetResult<Self> {
        Ok(match self {
            Self::DirectIdent(s) => Self::DirectIdent(s.budget_clone(b)?),
            Self::DynamicIndirect(s) => Self::DynamicIndirect(s.budget_clone(b)?),
        })
    }
}

impl BudgetClone for CCallArg {
    fn budget_clone(&self, b: &mut CacheBudget<'_>) -> CacheBudgetResult<Self> {
        Ok(match self {
            Self::ExactScalarType(t) => Self::ExactScalarType(t.budget_clone(b)?),
            Self::OrdinaryStringLiteral => Self::OrdinaryStringLiteral,
            Self::Unsupported => Self::Unsupported,
        })
    }
}

fn c_header() -> [u8; C_IR_CACHE_HEADER_LEN] {
    let mut header = [0u8; C_IR_CACHE_HEADER_LEN];
    header[..8].copy_from_slice(C_IR_CACHE_MAGIC);
    header[8..12].copy_from_slice(&C_IR_CACHE_FORMAT_VER.to_le_bytes());
    header
}

impl CFileExtractDto {
    /// Budgeted twin of `from_extraction`: each owned allocation is admitted first.
    fn from_extraction_budgeted(b: &mut CacheBudget<'_>, ext: &CFileExtraction) -> CacheBudgetResult<Self> {
        Ok(Self {
            rel_path: b.string(&ext.rel_path)?,
            module_name: b.string(&ext.module_name)?,
            admission_rule_ver: ext.admission_rule_ver,
            is_header: ext.is_header,
            is_admitted: ext.is_admitted,
            parse_status: ext.parse_status as u8,
            parse_error_count: ext.parse_error_count,
            has_top_level_parse_error: ext.has_top_level_parse_error,
            has_unsupported_lexing: ext.has_unsupported_lexing,
            has_pragma_once: ext.has_pragma_once,
            canonical_include_guard: ext.canonical_include_guard.budget_clone(b)?,
            symbols: b.vec(ext.symbols.iter(), |b, s| Ok(CSymbolDto {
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
                is_conditional: s.is_conditional,
            }))?,
            func_defs: ext.func_defs.budget_clone(b)?,
            top_level_items: ext.top_level_items.budget_clone(b)?,
            call_sites: ext.call_sites.budget_clone(b)?,
            referenced_idents: ext.referenced_idents.budget_clone(b)?,
            body_fp: b.string(&ext.body_fp)?,
            provider_fp: b.string(&ext.provider_fp)?,
            resolution_fp: b.string(&ext.resolution_fp)?,
        })
    }
}

fn encode_c_parsed_admitted(
    ext: &CFileExtraction,
    gov: &mut crate::resource::ResourceGovernor,
) -> CacheBudgetResult<(Vec<u8>, crate::resource::AdmissionGuard)> {
    let mut b = CacheBudget::new(gov, "c-cache-parsed-dto")?;
    let dto = CFileExtractDto::from_extraction_budgeted(&mut b, ext)?;
    let encoded = b.encode(&dto, &c_header());
    drop(dto);
    drop(b);
    encoded
}

/// Budgeted twin of `c_declaration_nodes` (last row for a key wins, as in
/// `BTreeMap::from_iter`).
fn c_declaration_nodes_budgeted(
    b: &mut CacheBudget<'_>,
    ext: &CFileExtraction,
) -> CacheBudgetResult<BTreeMap<String, CNodeDto>> {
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
        let fields = c_node_fields(ext, &key, symbol, fingerprint.as_deref());
        let node = CNodeDto {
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

fn c_unresolved_dto(b: &mut CacheBudget<'_>, u: &UnresolvedReference) -> CacheBudgetResult<CUnresDto> {
    let (reason_tag, reason_text, candidates) = match &u.reason {
        UnresolvedRefReason::ExternalOrMissingModule => (0, String::new(), Vec::new()),
        UnresolvedRefReason::SymbolNotFoundInModule => (1, String::new(), Vec::new()),
        UnresolvedRefReason::UnboundName => (2, String::new(), Vec::new()),
        UnresolvedRefReason::DynamicCallee => (3, String::new(), Vec::new()),
        UnresolvedRefReason::AmbiguousTarget { candidates } => (4, String::new(), b.strings(candidates)?),
        UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } => (5, String::new(), b.strings(candidates)?),
        UnresolvedRefReason::ParseErrorInSite => (6, String::new(), Vec::new()),
        UnresolvedRefReason::ReExportCycle => (7, String::new(), Vec::new()),
        UnresolvedRefReason::UnsupportedBuildConfig { detail } => (8, b.string(detail)?, Vec::new()),
        UnresolvedRefReason::MacroOrCfgUnsupported => (9, String::new(), Vec::new()),
        _ => (10, String::new(), Vec::new()),
    };
    Ok(CUnresDto {
        file: b.string(&u.file)?,
        enclosing_symbol: b.opt_string(u.enclosing_symbol.as_deref())?,
        line: u.line,
        kind: match u.kind {
            UnresolvedRefKind::Import => 0,
            UnresolvedRefKind::Call => 1,
            _ => 2,
        },
        raw_target: b.string(&u.raw_target)?,
        reason_tag,
        reason_text,
        candidates,
    })
}

/// Governed C cache row. Metadata, the parsed payload, declaration nodes and
/// the resolved payload are each admitted before allocation.
fn encode_cache_row_admitted(
    rel_path: &str, ext: &CFileExtraction,
    res: &PerFileResolution<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>, impl DependencyKeyRows>,
    rejected: &BTreeSet<String>,
    gov: &mut crate::resource::ResourceGovernor,
) -> CacheBudgetResult<crate::ir_cache::AdmittedCacheRow> {
    let summary = res.file_summary.as_ref().ok_or_else(|| {
        IrCacheError::Integrity(format!("missing FileIrSummary for '{rel_path}'"))
    })?;
    let mut meta = CacheBudget::new(gov, "c-cache-row-meta")?;
    let row_path = meta.string(rel_path)?;
    let content_blake3 = meta.string(&summary.content_blake3)?;
    let body_fp = meta.string(&ext.body_fp)?;
    let file_resolution_fp = meta.string(&ext.provider_fp)?;
    let resolution_fp = meta.string(&ext.resolution_fp)?;
    let parse_status = meta.string(&summary.capability.parse_status)?;
    let forward_file_deps = meta.tree_set(res.deps.keys().map(String::as_str))?;
    let unresolved_waiter_keys = meta.tree_set(res.waiters.keys().map(String::as_str))?;
    let meta_guard = meta.into_guard();
    let (parsed_payload, parsed_guard) = encode_c_parsed_admitted(ext, gov)?;
    let mut b = CacheBudget::new(gov, "c-cache-resolved-dto")?;
    let nodes = c_declaration_nodes_budgeted(&mut b, ext)?;
    let dto = CFileResolvedDto {
        nodes: b.vec(nodes.into_values(), |_, node| Ok(node))?,
        edges: b.vec(res.edges.as_ref().iter(), |b, e| Ok(CEdgeDto {
            src: b.string(&e.src)?,
            dst: b.string(&e.dst)?,
            relation: e.fields().relation as u8,
            confidence: e.fields().confidence as u8,
            prov_kind: match e.fields().kind {
                EdgeProvenanceKind::RelativeImportModule => 0,
                EdgeProvenanceKind::LexicalDirectCall => 1,
                EdgeProvenanceKind::ImportedDirectCall => 2,
                _ => 255,
            },
            site_file: b.string(&e.site_file)?,
            site_line: e.site_line,
            evidence: b.strings(&e.evidence)?,
        }))?,
        unresolved: b.vec(res.unresolved.as_ref().iter(), c_unresolved_dto)?,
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
        known_rejected_headers: b.vec(rejected.iter(), |b, h| b.string(h))?,
    };
    let encoded = b.encode(&dto, &c_header());
    drop(dto);
    drop(b);
    let (resolved_payload, resolved_guard) = encoded?;
    crate::ir_cache::AdmittedCacheRow::new(
        ExportedPartitionFile {
            rel_path: row_path,
            partition: "c",
            content_blake3,
            body_fp,
            file_resolution_fp,
            resolution_fp,
            resolution_completeness: match summary.resolution_completeness {
                IrResolutionCompleteness::Complete => "complete",
                IrResolutionCompleteness::ConservativeApproximate => "conservative_approximate",
            },
            parse_status,
            parse_error_count: summary.parse_error_count,
            has_wildcard_import: summary.has_wildcard_import,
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
    rel_path: &str, ext: &CFileExtraction, res: &PerFileResolution<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>, impl DependencyKeyRows>,
    rejected: &BTreeSet<String>,
) -> Result<ExportedPartitionFile, IrCacheError> {
    let summary = res.file_summary.as_ref().ok_or_else(|| {
        IrCacheError::Integrity(format!("missing FileIrSummary for '{rel_path}'"))
    })?;
    let parsed_payload = encode_c_parsed_v2(ext)?;
    let resolved_payload = encode_c_resolved_v2(res, rejected)?;
    Ok(ExportedPartitionFile {
        rel_path: rel_path.to_owned(),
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
        forward_file_deps: res.deps.keys().cloned().collect(),
        dep_group: None,
        unresolved_waiter_keys: res.waiters.keys().cloned().collect(),
    })
}

#[cfg(any(test, feature = "compact-test-support"))]
fn encode_c_parsed_v2(ext: &CFileExtraction) -> Result<Vec<u8>, IrCacheError> {
    let dto = CFileExtractDto::from_extraction(ext);
    let body = crate::ir_cache::encode_rkyv(&dto)?;
    let mut out = Vec::with_capacity(C_IR_CACHE_HEADER_LEN + body.len());
    out.extend_from_slice(C_IR_CACHE_MAGIC);
    out.extend_from_slice(&C_IR_CACHE_FORMAT_VER.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}
#[cfg(any(test, feature = "compact-test-support"))]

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

#[cfg(any(test, feature = "compact-test-support"))]
fn encode_c_resolved_v2(
    res: &PerFileResolution<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>, impl DependencyKeyRows>,
    known_rejected_headers: &BTreeSet<String>,
) -> Result<Vec<u8>, IrCacheError> {
    let summary = res.file_summary.as_ref().ok_or_else(|| {
        IrCacheError::Integrity("missing FileIrSummary during CIRV encode".to_string())
    })?;
    let dto = CFileResolvedDto {
        nodes: res.nodes.values().cloned().collect(),
        edges: res
            .edges
            .as_ref()
            .iter()
            .map(|e| CEdgeDto {
                src: e.src.clone(),
                dst: e.dst.clone(),
                relation: e.fields().relation as u8,
                confidence: e.fields().confidence as u8,
                prov_kind: match e.fields().kind {
                    EdgeProvenanceKind::RelativeImportModule => 0,
                    EdgeProvenanceKind::LexicalDirectCall => 1,
                    EdgeProvenanceKind::ImportedDirectCall => 2,
                    _ => 255,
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
        module_deps: res.deps.keys().cloned().collect(),
        waiters: res.waiters.keys().cloned().collect(),
        known_rejected_headers: known_rejected_headers.iter().cloned().collect(),
    };
    let body = crate::ir_cache::encode_rkyv(&dto)?;
    let mut out = Vec::with_capacity(C_IR_CACHE_HEADER_LEN + body.len());
    out.extend_from_slice(C_IR_CACHE_MAGIC);
    out.extend_from_slice(&C_IR_CACHE_FORMAT_VER.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}
#[cfg(any(test, feature = "compact-test-support"))]

fn decode_c_resolved_v2(
    bytes: &[u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
) -> Result<(PerFileResolution, Vec<String>), IrCacheError> {
    let body = validate_c_header(bytes)?;
    let dto: CFileResolvedDto = decode_rkyv(body, max_blob_bytes, max_total_bytes, decoded_acc)?;
    c_resolution_from_dto(dto)
}

fn c_resolution_from_dto(dto: CFileResolvedDto) -> Result<(PerFileResolution, Vec<String>), IrCacheError> {
    let nodes = dto.nodes.into_iter().map(|node| {
        (node.canonical_key.clone(), node)
    }).collect();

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
        edges.push(PartitionEdge::new(
            e.src, e.dst, relation, prov_kind, e.site_file, e.site_line, e.evidence,
        ).with_confidence(confidence));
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
    use crate::export_index::{FileExportSummaries, SummaryCapacity};
    use crate::ir_cache::CacheRowVisitor;
    use crate::partition_driver::{
        admit_partition_index, admit_working_set, compact_error, declaration_file, mul_work,
        DependencySink, LanguagePartitionDriver, RustBatchScratch, SourceBatch, SourceBatches,
    };
    use crate::publish::PublishError;
    use crate::resource::{AdmissionGuard, BudgetedVec, CapacityClass, ResourceGovernor};
    use crate::workspace_ir::PartitionKind;
    use std::mem::size_of;
    use tree_sitter::Parser;

    struct CallNames {
        // The optional name marks functions with call sites and no direct target.
        rows: BudgetedVec<(usize, Option<String>)>,
        _text: AdmissionGuard,
    }

    impl CallNames {
        fn get(&self, def: usize) -> Option<impl Iterator<Item = &String> + Clone> {
            let rows = self.rows.as_slice();
            let start = rows.partition_point(|(idx, _)| *idx < def);
            let end = start + rows[start..].partition_point(|(idx, _)| *idx == def);
            (start != end).then(|| rows[start..end].iter().filter_map(|(_, name)| name.as_ref()))
        }

        fn iter_names(&self) -> impl Iterator<Item = &String> {
            self.rows.iter().filter_map(|(_, name)| name.as_ref())
        }
    }

    #[derive(Default)]
    pub(crate) struct CPartitionDriver {
        parser: Option<Parser>,
        exports: FileExportSummaries<CFileExtraction>,
        call_names: FileExportSummaries<CallNames>,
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

    fn remember_calls(
        ext: &CFileExtraction, gov: &mut ResourceGovernor,
    ) -> Result<CallNames, ResourceBudgetError> {
        const PHASE: &str = "compact-builder";
        const TEXT: &str = "c-call-name-text";
        let mut rows = gov.budgeted_vec(CapacityClass::PersistentGraph, PHASE, "c-call-name-rows")?;
        let mut text = admit_partition_index(gov, TEXT, &[])?;
        for call in &ext.call_sites {
            let (direct, enclosing) = match &call.kind {
                CCallKind::DirectIdent(name) => (Some(name.as_str()), call.enclosing_call_targets.as_slice()),
                _ => (None, &[][..]),
            };
            for name in std::iter::once(direct).chain(enclosing.iter().map(|name| Some(name.as_str()))) {
                let target = (call.func_def_idx, name);
                let Err(index) = rows.as_slice().binary_search_by(|(def, known): &(usize, Option<String>)| {
                    (*def, known.as_deref()).cmp(&target)
                }) else {
                    continue;
                };
                if let Some(name) = name {
                    let reservation = admit_partition_index(gov, TEXT, &[(1, name.len())])?;
                    let mut bytes = crate::resource::allocate_admitted_vec(name.len(), PHASE, TEXT)?;
                    bytes.extend_from_slice(name.as_bytes());
                    let owned = String::from_utf8(bytes).expect("copied UTF-8 call name");
                    rows.try_insert(index, (call.func_def_idx, Some(owned)))?;
                    text.absorb(reservation);
                } else {
                    rows.try_insert(index, (call.func_def_idx, None))?;
                }
            }
        }
        Ok(CallNames { rows, _text: text })
    }

    fn c_captured_rows<T>(
        count: usize, exact: bool, resource: &'static str,
    ) -> Result<Vec<T>, ResourceBudgetError> {
        if exact {
            crate::resource::allocate_admitted_vec(count, "compact-builder", resource)
        } else {
            Ok(Vec::with_capacity(count))
        }
    }

    fn c_captured_text(text: &str, exact: bool, resource: &'static str) -> Result<String, ResourceBudgetError> {
        let mut bytes = c_captured_rows(text.len(), exact, resource)?;
        bytes.extend_from_slice(text.as_bytes());
        Ok(String::from_utf8(bytes).expect("copied UTF-8 C context text"))
    }

    fn c_captured_sig(sig: &CSigStatus, exact: bool) -> Result<CSigStatus, ResourceBudgetError> {
        if !exact {
            return Ok(sig.clone());
        }
        let copy_type = |source: &crate::c_lang::CSimpleType| {
            let mut qualifiers = c_captured_rows(source.ptr_quals.len(), true, "c-tu-captured-type-qualifiers")?;
            qualifiers.extend_from_slice(&source.ptr_quals);
            Ok::<_, ResourceBudgetError>(crate::c_lang::CSimpleType {
                base: source.base, base_const: source.base_const, base_volatile: source.base_volatile,
                ptr_quals: qualifiers,
            })
        };
        match sig {
            CSigStatus::Supported { ret, params, is_variadic } => {
                let mut retained = c_captured_rows(params.len(), true, "c-tu-captured-parameters")?;
                for param in params {
                    retained.push(copy_type(param)?);
                }
                Ok(CSigStatus::Supported { ret: copy_type(ret)?, params: retained, is_variadic: *is_variadic })
            }
            CSigStatus::Unsupported { reason } => Ok(CSigStatus::Unsupported {
                reason: c_captured_text(reason, true, "c-tu-captured-text")?,
            }),
        }
    }

    struct AdmittedTuPath {
        path: String,
        _text: AdmissionGuard,
    }

    enum TuSeenPaths {
        Ordinary(BTreeSet<String>),
        Exact(BudgetedVec<AdmittedTuPath>),
    }

    impl TuSeenPaths {
        fn new(governor: &ResourceGovernor) -> Result<Self, ResourceBudgetError> {
            if governor.uses_exact_vec_layouts() {
                Ok(Self::Exact(governor.budgeted_vec(
                    CapacityClass::TransientWorking, "compact-builder", "c-tu-seen-rows",
                )?))
            } else {
                Ok(Self::Ordinary(BTreeSet::new()))
            }
        }

        fn contains(&self, path: &str) -> bool {
            match self {
                Self::Ordinary(paths) => paths.contains(path),
                Self::Exact(paths) => paths.as_slice().binary_search_by(|key| key.path.as_str().cmp(path)).is_ok(),
            }
        }

        fn insert(&mut self, path: &str, governor: &mut ResourceGovernor) -> Result<(), ResourceBudgetError> {
            match self {
                Self::Ordinary(paths) => {
                    paths.insert(path.to_owned());
                    Ok(())
                }
                Self::Exact(paths) => {
                    if let Err(index) = paths.as_slice().binary_search_by(|key| key.path.as_str().cmp(path)) {
                        const RESOURCE: &str = "c-tu-seen-text";
                        let admission = admit_working_set(governor, RESOURCE, &[(1, path.len())])?;
                        let mut text = crate::resource::allocate_admitted_vec(path.len(), "compact-builder", RESOURCE)?;
                        text.extend_from_slice(path.as_bytes());
                        let path = String::from_utf8(text).expect("copied UTF-8 C TU path");
                        paths.try_insert(index, AdmittedTuPath { path, _text: admission })?;
                    }
                    Ok(())
                }
            }
        }
    }

    pub(super) struct TuAdmission<'a> {
        governor: ResourceGovernor,
        names: &'a dyn SummaryLookup<CallNames>,
        seen: TuSeenPaths,
        working: AdmissionGuard,
        partition: Option<&'a mut AdmissionGuard>,
    }

    impl<'a> TuAdmission<'a> {
        fn new(
            gov: &mut ResourceGovernor, names: &'a dyn SummaryLookup<CallNames>,
            partition: Option<&'a mut AdmissionGuard>,
        ) -> Result<Self, ResourceBudgetError> {
            Ok(Self {
                working: admit_working_set(gov, "c-tu-working", &[])?,
                governor: gov.clone(),
                names,
                seen: TuSeenPaths::new(gov)?,
                partition,
            })
        }

        pub(super) fn governor(&self) -> &ResourceGovernor {
            &self.governor
        }

        pub(super) fn admit_file(&mut self, ext: &CFileExtraction) -> Result<(), ResourceBudgetError> {
            if self.seen.contains(&ext.rel_path) {
                return Ok(());
            }
            const RESOURCE: &str = "c-tu-working";
            let mut bytes = SummaryCapacity::default();
            if matches!(self.seen, TuSeenPaths::Ordinary(_)) {
                bytes.add(name_row())?;
                bytes.text(&ext.rel_path)?;
            }
            for item in &ext.top_level_items {
                match item {
                    CTopLevelItem::FuncDef(idx) => {
                        let def = &ext.func_defs[*idx];
                        bytes.add(tree_row::<String, TuFuncState>())?;
                        bytes.texts([&def.name, &ext.rel_path])?;
                        for part in ext.symbols[def.symbol_idx].key.canonical_parts() {
                            bytes.add(part.len())?;
                        }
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
                        bytes.add(tree_row::<String, String>() + size_of::<PartitionEdge>() + size_of::<UnresolvedReference>())?;
                        include_bytes(&mut bytes, &inc.kind)?;
                    }
                    _ => {}
                }
            }
            // A header appears once in either active stack at a time. Its pragma
            // and canonical guard entries may remain after both stacks pop.
            bytes.add(4 * (size_of::<String>() + size_of::<(String, usize)>()))?;
            bytes.add(name_row() + tree_row::<String, String>())?;
            bytes.add(mul_work(4, ext.rel_path.len(), RESOURCE)?)?;
            bytes.texts(&ext.canonical_include_guard)?;
            self.working.absorb(admit_working_set(&mut self.governor, RESOURCE, &[(1, bytes.bytes())])?);
            self.seen.insert(&ext.rel_path, &mut self.governor)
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
            let Some(names) = self.names.get(path).and_then(|f| f.get(def)) else { return Ok(None) };
            let exact = self.governor.uses_exact_vec_layouts();
            let mut bytes = SummaryCapacity::default();
            for name in names.clone() {
                for present in [
                    state.non_guard_macros.contains(name),
                    state.guard_owners.contains_key(name),
                    state.ordinary_shadows.contains(name),
                ] {
                    if present {
                        bytes.add(if exact { size_of::<String>() } else { name_row() })?;
                        bytes.text(name)?;
                    }
                }
                if let Some(decl) = state.decl_table.get(name) {
                    bytes.add(if exact { size_of::<(String, TuFuncState)>() } else { tree_row::<String, TuFuncState>() })?;
                    bytes.text(name)?;
                    signature_bytes(&mut bytes, &decl.sig)?;
                    if let Some((file, key, _, _)) = &decl.in_tu_def {
                        bytes.texts([file, key])?;
                    }
                }
            }
            self.reserve(bytes.bytes(), retained)?;
            // Each projected context owns the exact names and declarations it can query.
            let copy_names = |keys: &mut dyn Iterator<Item = &String>, count| {
                let mut storage = c_captured_rows(count, exact, "c-tu-captured-name-rows")?;
                for name in keys {
                    storage.push(c_captured_text(name, exact, "c-tu-captured-text")?);
                }
                Ok::<_, ResourceBudgetError>(CContextNames(storage))
            };
            let macros = names.clone().filter(|name| state.non_guard_macros.contains(*name));
            let guards = names.clone().filter(|name| state.guard_owners.contains_key(*name));
            let shadows = names.clone().filter(|name| state.ordinary_shadows.contains(*name));
            let decls = names.filter_map(|name| state.decl_table.get(name).map(|decl| (name, decl)));
            let mut decl_table = c_captured_rows(decls.clone().count(), exact, "c-tu-captured-declaration-rows")?;
            for (name, declaration) in decls {
                let local = declaration.in_tu_def.as_ref().map(|(file, key, durable, clean)| {
                    Ok::<_, ResourceBudgetError>((
                        c_captured_text(file, exact, "c-tu-captured-text")?,
                        c_captured_text(key, exact, "c-tu-captured-text")?,
                        *durable, *clean,
                    ))
                }).transpose()?;
                decl_table.push((c_captured_text(name, exact, "c-tu-captured-text")?, TuFuncState {
                    effective_linkage: declaration.effective_linkage,
                    sig: c_captured_sig(&declaration.sig, exact)?,
                    in_tu_def: local,
                }));
            }
            Ok(Some(CapturedCallContext {
                tu_tainted: state.tu_tainted,
                only_missing_include_taint: state.only_missing_include_taint,
                non_guard_macros: copy_names(&mut macros.clone(), macros.count())?,
                active_guard_macros: copy_names(&mut guards.clone(), guards.count())?,
                ordinary_shadows: copy_names(&mut shadows.clone(), shadows.count())?,
                decl_table: CContextDecls(decl_table),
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
        bytes.add(size_of::<PartitionEdge>() + size_of::<UnresolvedReference>())?;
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
        for name in calls.iter_names() {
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
            let ext = extract_c_file_with_syntax(Some(parser), &batch.entry.rel_path, batch.bytes(), Some(scratch), |scratch, tree| {
                scratch.admit_syntax(tree.root_node(), |node| match node.kind() {
                    "function_definition" =>
                        size_of::<CFuncDefInfo>() + size_of::<CSymbol>() + size_of::<crate::compact_ir::CompactNodeFields<'_>>() + size_of::<CTopLevelItem>(),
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

    fn insert_c_summary(
        driver: &mut CPartitionDriver, mut ext: CFileExtraction, gov: &mut ResourceGovernor,
    ) -> Result<(), ResourceBudgetError> {
        let names = remember_calls(&ext, gov)?;
        driver.call_names.insert_at_path(&ext.rel_path, names, SummaryCapacity::default(), gov)?;
        ext.call_sites = Vec::new();
        let bytes = export_capacity(&ext)?;
        driver.exports.insert(ext, |ext| std::borrow::Cow::Borrowed(ext.rel_path.as_str()), bytes, gov)
    }

    struct CResolutionContext<'a> {
        exports: &'a dyn SummaryLookup<CFileExtraction>,
        calls: &'a dyn SummaryLookup<CallNames>,
        rejected: &'a BTreeSet<String>,
        headers: BTreeSet<String>,
        candidates: BTreeMap<String, Vec<GlobalDefCandidate>>,
        observations: BTreeMap<String, Vec<IncluderHeaderObservation>>,
        _headers: AdmissionGuard,
        _catalog: AdmissionGuard,
    }

    impl<'a> CResolutionContext<'a> {
        fn build(
            exports: &'a dyn SummaryLookup<CFileExtraction>, calls: &'a dyn SummaryLookup<CallNames>,
            rejected: &'a BTreeSet<String>, gov: &mut ResourceGovernor,
        ) -> Result<Self, ResourceBudgetError> {
            let mut header_bytes = SummaryCapacity::default();
            for (name, ext) in exports.iter_items() {
                if ext.is_header {
                    header_bytes.add(name_row())?;
                    header_bytes.text(name)?;
                }
            }
            let header_guard = admit_partition_index(gov, "c-admitted-headers", &[(1, header_bytes.bytes())])?;
            let headers = exports.iter_items().filter(|(_, ext)| ext.is_header)
                .map(|(name, _)| name.clone()).collect();
            let mut catalog = admit_partition_index(gov, "c-tu-catalog", &[])?;
            let mut candidates = BTreeMap::<String, Vec<GlobalDefCandidate>>::new();
            let mut observations = BTreeMap::new();
            for (path, ext) in exports.iter_items().filter(|(_, ext)| !ext.is_header) {
                let mut admission = Some(TuAdmission::new(gov, calls, Some(&mut catalog))?);
                let eval = evaluate_tu_for_file(
                    path, ext, exports, &headers, rejected, Some(&mut observations),
                    false, true, &mut admission,
                )?;
                for (name, candidate) in eval.global_candidates {
                    candidates.entry(name).or_default().push(candidate);
                }
            }
            Ok(Self { exports, calls, rejected, headers, candidates, observations,
                _headers: header_guard, _catalog: catalog })
        }

        fn with_resolution<E: From<ResourceBudgetError>>(
            &self, ext: &CFileExtraction, emit_declarations: bool, gov: &mut ResourceGovernor,
            visit: impl FnOnce(CompactCResolution, &mut ResourceGovernor) -> Result<(), E>,
        ) -> Result<(), E> {
            let mut admission = Some(TuAdmission::new(gov, self.calls, None)?);
            let _context_slots = admit_working_set(gov, "c-tu-context-slots",
                &[(ext.func_defs.len(), size_of::<CapturedCallContext>())])?;
            let eval = evaluate_tu_for_file(
                &ext.rel_path, ext, self.exports, &self.headers, self.rejected, None,
                true, false, &mut admission,
            )?;
            let mut output = ResolverOutputAdmission::new(gov)?;
            let observed = self.observations.get(&ext.rel_path).map(Vec::as_slice);
            let _dependencies = admit_dependency_output(
                ext, self.calls.get(&ext.rel_path).expect("C export has a call-name index"), &self.candidates, observed, gov,
            )?;
            let resolved = resolve_single_c_file(
                ext, eval, &self.candidates,
                observed, emit_declarations, Some(&mut output),
            )?;
            visit(resolved, gov)
        }
    }

    pub(crate) fn resolve_cached_c_edits(
        rows: &mut Vec<HydratedPartitionFile>, batches: &SourceBatches<'_>,
        limits: priornoesis_storage::IrCacheLimits, gov: &mut ResourceGovernor,
    ) -> Result<(usize, usize), crate::ir_cache::CompactCacheLoadError> {
        validate_c_cache_headers_admitted(rows.iter(), limits, gov)?;
        let previous = crate::ir_cache::rebuild_partition_rows(rows, batches, crate::workspace_ir::PartitionKind::C);
        let count = batches.entries(PartitionKind::C).count();
        let _plan = admit_working_set(gov, "c-cache-edit-plan", &[
            (previous.len(), size_of::<&str>() + 128),
            (count, size_of::<Option<HydratedPartitionFile>>() + size_of::<Option<(Vec<u8>, AdmissionGuard)>>()),
        ])?;
        let mut driver = CPartitionDriver::default();
        let mut rejected_before = None;
        let mut decoded = 0;
        let mut old = previous.iter().peekable();
        let mut parsed = Vec::with_capacity(count);
        let mut full = false;
        let mut edits = 0;
        let mut validation = |row: &HydratedPartitionFile, gov: &mut ResourceGovernor| {
            let ((ext, _), guard) = decode_verified_c_file_admitted(
                row, limits, &mut decoded, &mut rejected_before, gov,
            )?;
            Ok::<_, crate::ir_cache::CompactCacheLoadError>((ext, guard))
        };
        for entry in batches.entries(PartitionKind::C) {
            while old.peek().is_some_and(|row| row.rel_path < entry.rel_path) {
                validation(old.next().expect("peeked C cache row"), gov)?;
                full = true;
            }
            let previous_row = old.next_if(|row| row.rel_path == entry.rel_path);
            let cached = previous_row.map(|row| validation(row, gov)).transpose()?;
            let unchanged = previous_row.is_some_and(|row| {
                let mut digest = [0; 32];
                hex::decode_to_slice(&row.content_blake3, &mut digest).is_ok()
                    && digest == entry.content_blake3
            });
            if let Some((ext, _hold)) = cached.filter(|_| unchanged) {
                insert_c_summary(&mut driver, ext, gov)?;
                parsed.push((entry.rel_path.as_str(), None));
            } else {
                let batch = batches.read_batch(entry, gov)?;
                let mut scratch = batch.rust_scratch(gov)?;
                let ext = driver.parse(&batch, &mut scratch)?;
                full |= ext.is_header || previous_row.is_none_or(|row| row.file_resolution_fp != ext.provider_fp)
                    || previous.iter().any(|row| row.expected_file_deps.contains(&entry.rel_path));
                let (payload, held) = encode_c_parsed_admitted(&ext, gov)?;
                parsed.push((entry.rel_path.as_str(), Some((payload, held))));
                insert_c_summary(&mut driver, ext, gov)?;
                edits += 1;
            }
        }
        for row in old {
            validation(row, gov)?;
            full = true;
        }
        let rejected = &batches.inventory.c_rejected_header_paths;
        full |= rejected_before.as_ref().is_some_and(|(previous, _)| previous != rejected);
        let ctx = CResolutionContext::build(&driver.exports, &driver.call_names, rejected, gov)?;
        let mut resolved = 0;
        let mut previous = previous.into_iter().peekable();
        for (path, edit) in parsed {
            while previous.peek().is_some_and(|row| row.rel_path.as_str() < path) {
                previous.next();
            }
            let mut old = previous.next_if(|row| row.rel_path == path);
            if let Some(row) = old.take_if(|_| !full && edit.is_none()) {
                rows.push(row);
                continue;
            }
            let ((ext, _parsed_guard), held_len) = if let Some((payload, _hold)) = edit.as_ref() {
                let decoded = decode_c_parsed_admitted(
                    payload, usize::MAX, limits.max_total_hydrated_bytes.max(payload.len()), &mut 0, gov, true,
                )?;
                (decoded, payload.len())
            } else {
                let row = old.as_ref().expect("C resolution requires a checked or freshly parsed payload");
                let parsed_bytes = row.parsed_payload_admitted(limits, gov)?;
                let decoded = decode_c_parsed_admitted(
                    &parsed_bytes,
                    limits.max_blob_bytes,
                    limits.max_total_hydrated_bytes.max(parsed_bytes.len()),
                    &mut 0,
                    gov,
                    false,
                )?;
                let len = parsed_bytes.len();
                (decoded, len)
            };
            let _ = held_len;
            ctx.with_resolution(&ext, false, gov, |result, gov| {
                rows.push(encode_cache_row_admitted(&ext.rel_path, &ext, &result, rejected, gov)?.into_hydrated(gov)?);
                Ok::<_, crate::ir_cache::CompactCacheLoadError>(())
            })?;
            resolved += 1;
        }
        Ok((edits, resolved))
    }

    impl LanguagePartitionDriver for CPartitionDriver {
        fn kind(&self) -> PartitionKind { PartitionKind::C }

        fn extract_batch(
            &mut self, batch: &SourceBatch<'_>, sink: &mut CompactGraphSink, gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            let mut scratch = batch.rust_scratch(gov)?;
            let ext = self.parse(batch, &mut scratch)?;
            if !ext.is_admitted {
                return Ok(());
            }
            let summary = declaration_file(&ext.rel_path, &ext.module_name, &ext.body_fp);
            let file = sink.emit_file(&summary, gov).map_err(compact_error)?;
            crate::partition_driver::visit_keyed_declarations(
                &ext.rel_path, &ext.symbols, |symbol| &symbol.key, gov,
                |key, symbol, gov| {
                    let fingerprint = symbol.and_then(|symbol| symbol.fingerprint.as_ref())
                        .map(|value| value.as_storage_string());
                    let fields = c_node_fields(&ext, key, symbol, fingerprint.as_deref());
                    sink.emit_node_fields(file, key, fields, gov).map_err(compact_error)
                },
            )?;
            insert_c_summary(self, ext, gov)?;
            Ok(())
        }

        fn resolve_partition(
            &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink,
            deps: &mut DependencySink, gov: &mut ResourceGovernor,
            mut cache_rows: Option<CacheRowVisitor<'_>>,
        ) -> Result<(), PublishError> {
            let exports = std::mem::take(&mut self.exports);
            let calls = std::mem::take(&mut self.call_names);
            let rejected = &batches.inventory.c_rejected_header_paths;
            let ctx = CResolutionContext::build(&exports, &calls, rejected, gov)?;
            let kind = self.kind();
            batches.process(kind, gov, |batch, gov| {
                if exports.get(&batch.entry.rel_path).is_none() {
                    return Ok(());
                }
                let mut scratch = batch.rust_scratch(gov)?;
                let ext = self.parse(batch, &mut scratch)?;
                ctx.with_resolution(&ext, false, gov, |resolved, gov| {
                    let summary = resolved.file_summary.as_ref().expect("C file summary");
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
                        let row = encode_cache_row_admitted(&ext.rel_path, &ext, &resolved, rejected, gov);
                        if !crate::ir_cache::deliver_cache_row(capture, row)? {
                            cache_rows = None;
                        }
                    }
                    Ok(())
                })
            })
        }
    }
}

fn validate_c_cache_headers<'a>(
    entries: impl IntoIterator<Item = &'a HydratedPartitionFile>,
) -> Result<(), IrCacheError> {
    validate_c_cache_headers_inner(entries, |e| {
        let (p_ver, _) = inspect_c_header(&e.parsed_payload)?;
        let (r_ver, _) = inspect_c_header(&e.resolved_payload)?;
        Ok((p_ver, r_ver))
    })
}

fn validate_c_cache_headers_admitted<'a>(
    entries: impl IntoIterator<Item = &'a HydratedPartitionFile>,
    limits: priornoesis_storage::IrCacheLimits,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<(), crate::ir_cache::CompactCacheLoadError> {
    validate_c_cache_headers_inner(entries, |e| {
        let p_bytes = e.parsed_payload_admitted(limits, gov)?;
        let (p_ver, _) = inspect_c_header(&p_bytes)?;
        drop(p_bytes);
        let r_bytes = e.resolved_payload_admitted(limits, gov)?;
        let (r_ver, _) = inspect_c_header(&r_bytes)?;
        Ok((p_ver, r_ver))
    })
}

fn validate_c_cache_headers_inner<'a, E: From<IrCacheError>>(
    entries: impl IntoIterator<Item = &'a HydratedPartitionFile>,
    mut inspect: impl FnMut(&HydratedPartitionFile) -> Result<(u32, u32), E>,
) -> Result<(), E> {
    let mut seen_ver: Option<u32> = None;
    for entry in entries {
        if entry.partition != "c" {
            return Err(IrCacheError::IncompatiblePartition(format!(
                "expected partition 'c', got '{}'",
                entry.partition
            )).into());
        }
        if !is_c_candidate_path(&entry.rel_path) {
            return Err(IrCacheError::IncompatiblePartition(format!(
                "non-C path '{}' in C cache partition",
                entry.rel_path
            )).into());
        }
        let (p_ver, r_ver) = inspect(entry)?;
        if p_ver != r_ver {
            return Err(IrCacheError::Codec(format!(
                "mixed CIRV framing between parsed ({p_ver}) and resolved ({r_ver}) for '{}'",
                entry.rel_path
            )).into());
        }
        if let Some(prev_ver) = seen_ver {
            if prev_ver != p_ver {
                return Err(IrCacheError::Codec(format!(
                    "mixed CIRV framing across C partition entries ({prev_ver} vs {p_ver})"
                )).into());
            }
        } else {
            seen_ver = Some(p_ver);
        }
    }
    if let Some(ver) = seen_ver {
        if ver != C_IR_CACHE_FORMAT_VER {
            return Err(IrCacheError::IncompatiblePartition(format!(
                "C cache payload version {ver} != expected {C_IR_CACHE_FORMAT_VER}"
            )).into());
        }
    }
    Ok(())
}
#[cfg(any(test, feature = "compact-test-support"))]

fn decode_verified_c_file(
    entry: &HydratedPartitionFile, max_blob_bytes: usize, max_total_bytes: usize, decoded_acc: &mut usize,
    expected_rejected_headers: &mut Option<BTreeSet<String>>,
) -> Result<(CFileExtraction, PerFileResolution), IrCacheError> {
    decode_verified_c_payloads(
        entry,
        &entry.parsed_payload,
        &entry.resolved_payload,
        max_blob_bytes,
        max_total_bytes,
        decoded_acc,
        expected_rejected_headers,
    )
}

fn decode_verified_c_file_admitted(
    entry: &HydratedPartitionFile,
    limits: priornoesis_storage::IrCacheLimits,
    decoded_acc: &mut usize,
    expected_rejected_headers: &mut Option<(BTreeSet<String>, crate::resource::AdmissionGuard)>,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<((CFileExtraction, PerFileResolution), crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    let parsed_bytes = entry.parsed_payload_admitted(limits, gov)?;
    let (ext, mut guard) = decode_c_parsed_admitted(
        &parsed_bytes, limits.max_blob_bytes, limits.max_total_hydrated_bytes, decoded_acc, gov, false,
    )?;
    drop(parsed_bytes);
    check_c_admission(entry, &ext)?;
    {
        let _validation = crate::ir_cache::admit_cache_working_set(gov, "c-cached-validation", &[(1, c_validation_bytes(&ext)?)])?;
        check_c_fingerprints(entry, &ext)?;
    }
    let resolved_bytes = entry.resolved_payload_admitted(limits, gov)?;
    let ((res, entry_rejected), resolved_guard) = decode_c_resolved_admitted(
        &resolved_bytes, limits.max_blob_bytes, limits.max_total_hydrated_bytes, decoded_acc, gov,
    )?;
    drop(resolved_bytes);
    guard.absorb(resolved_guard);
    let entry_rej_set: BTreeSet<String> = entry_rejected.into_iter().collect();
    match expected_rejected_headers {
        Some((prev_rej, _)) if prev_rej != &entry_rej_set => {
            return Err(IrCacheError::Integrity(format!(
                "mismatched rejected-header inventory in hydrated C entry '{}'",
                entry.rel_path
            )).into());
        }
        Some(_) => {}
        None => {
            let retained = c_rejected_heap(&entry_rej_set)?;
            *expected_rejected_headers = Some((entry_rej_set, guard.split_off(retained as u64)));
        }
    }
    check_c_resolution(entry, &ext, &res)?;
    Ok(((ext, res), guard))
}

fn check_c_admission(entry: &HydratedPartitionFile, ext: &CFileExtraction) -> Result<(), IrCacheError> {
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
    Ok(())
}

fn check_c_fingerprints(entry: &HydratedPartitionFile, ext: &CFileExtraction) -> Result<(), IrCacheError> {
    if ext.body_fp != entry.content_blake3
        || ext.body_fp != entry.body_fp
        || recompute_c_provider_fp(ext) != entry.file_resolution_fp
        || recompute_c_resolution_fp(ext) != entry.resolution_fp
    {
        return Err(IrCacheError::IncompatiblePartition(format!(
            "stale or mismatched C cache metadata for '{}'",
            entry.rel_path
        )));
    }
    Ok(())
}

fn check_c_resolution(entry: &HydratedPartitionFile, ext: &CFileExtraction, res: &PerFileResolution) -> Result<(), IrCacheError> {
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
    Ok(())
}
#[cfg(any(test, feature = "compact-test-support"))]

fn decode_verified_c_payloads(
    entry: &HydratedPartitionFile,
    parsed_payload: &[u8],
    resolved_payload: &[u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
    expected_rejected_headers: &mut Option<BTreeSet<String>>,
) -> Result<(CFileExtraction, PerFileResolution), IrCacheError> {
    let ext = decode_c_parsed_v2(
        parsed_payload,
        max_blob_bytes,
        max_total_bytes,
        decoded_acc,
    )?;
    check_c_admission(entry, &ext)?;
    check_c_fingerprints(entry, &ext)?;
    let (res, entry_rejected) = decode_c_resolved_v2(
        resolved_payload,
        max_blob_bytes,
        max_total_bytes,
        decoded_acc,
    )?;
    let entry_rej_set: BTreeSet<String> = entry_rejected.into_iter().collect();
    if let Some(prev_rej) = expected_rejected_headers {
        if prev_rej != &entry_rej_set {
            return Err(IrCacheError::Integrity(format!(
                "mismatched rejected-header inventory in hydrated C entry '{}'",
                entry.rel_path
            )));
        }
    } else {
        *expected_rejected_headers = Some(entry_rej_set);
    }
    check_c_resolution(entry, &ext, &res)?;
    Ok((ext, res))
}

pub(crate) fn cached_c_inventory_matches(
    first: &HydratedPartitionFile, rejected: &BTreeSet<String>,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<bool, crate::ir_cache::CompactCacheLoadError> {
    let resolved_bytes = first.resolved_payload_admitted(priornoesis_storage::IrCacheLimits::default(), gov)?;
    let (_, bytes) = inspect_c_header(&resolved_bytes)?;
    crate::ir_cache::with_checked_cache_archive::<CFileResolvedDto, _>(
        bytes, gov, "c-cached-header-inventory", |resolved| {
            Ok(resolved.known_rejected_headers.len() == rejected.len()
                && resolved.known_rejected_headers.iter().zip(rejected)
                    .all(|(old, live)| old.as_str() == live))
        },
    )
}

pub(crate) fn emit_cached_c(
    rows: &[HydratedPartitionFile], limits: priornoesis_storage::IrCacheLimits,
    sink: &mut crate::compact_ir::CompactGraphSink,
    mut relationships: Option<&mut crate::partition_driver::DependencySink>,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<(), crate::ir_cache::CompactCacheLoadError> {
    use crate::partition_driver::compact_error;
    use crate::workspace_ir::PartitionKind;

    if relationships.is_none() {
        validate_c_cache_headers_admitted(rows, limits, gov)?;
    }
    let mut rejected = None;
    let mut decoded = 0;
    for row in rows {
        if let Some(deps) = relationships.as_deref_mut() {
            let (resolved, _resolved_guard) = {
                let resolved_bytes = row.resolved_payload_admitted(limits, gov)?;
                let ((resolved, _), guard) = decode_c_resolved_admitted(
                    &resolved_bytes, limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut decoded, gov,
                )?;
                (resolved, guard)
            };
            for edge in &resolved.edges {
                sink.emit_partition_edge(edge, gov).map_err(compact_error)?;
            }
            for reference in &resolved.unresolved {
                sink.emit_unresolved(reference, gov).map_err(compact_error)?;
            }
            deps.emit(sink, PartitionKind::C, &row.rel_path, resolved.deps.iter().map(String::as_str),
                resolved.waiters.iter().map(String::as_str), false, gov)?;
        } else {
            let ((_, resolved), _file_guard) = decode_verified_c_file_admitted(
                row, limits, &mut decoded, &mut rejected, gov,
            )?;
            let summary = resolved.file_summary.as_ref().expect("validated C cached summary");
            let file = sink.emit_file(summary, gov).map_err(compact_error)?;
            for (key, node) in &resolved.nodes {
                sink.emit_node_fields(file, key, node.compact_fields(), gov).map_err(compact_error)?;
            }
        }
    }
    Ok(())
}

pub(crate) use compact_driver::{resolve_cached_c_edits, CPartitionDriver};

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
    for boundary in [
        "parser-collections", "c-tu-catalog", "c-tu-context", "c-tu-quoted-include", "resolver-output",
    ] {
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
    use crate::ir_cache::decode_admission_controls::{covered, covered_and_denied, rows};

    #[test]
    fn s4_hydration_c_decode_admission_covers_parsed_and_resolved_heavy_rows() {
        let limits = priornoesis_storage::IrCacheLimits::default();
        for (calls, decls) in [(0usize, 0usize), (25, 0), (40, 30), (3_500, 0), (7_000, 0), (0, 2_000), (3_500, 2_000)] {
            let body: String = (0..calls).map(|i| format!("    missing_target_{i:05}(x + {});\n", i % 7)).collect();
            let defs: String = (0..decls).map(|i| format!("int declared_{i:05}(int a, const char *b) {{ return a; }}\n")).collect();
            let mut srcs = BTreeMap::new();
            srcs.insert("src/heavy.c".to_string(), format!("#include \"tiny.h\"\n{defs}void heavy_entry(int x) {{\n{body}}}\n").into_bytes());
            srcs.insert("src/tiny.h".to_string(), b"int tiny_value(void);\n".to_vec());
            srcs.insert("src/tiny.c".to_string(), b"#include \"tiny.h\"\nint tiny_value(void) { return 1; }\n".to_vec());
            let rows = rows(CGraphBuilder::build_from_sources(&srcs).export_cache_entries().unwrap());
            for row in &rows {
                let label = format!("c calls={calls} decls={decls} {}", row.rel_path);
                covered_and_denied(&format!("{label} parsed"), |gov| {
                    decode_c_parsed_admitted(&row.parsed_payload, limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut 0, gov, false)
                });
                covered_and_denied(&format!("{label} resolved"), |gov| {
                    decode_c_resolved_admitted(&row.resolved_payload, limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut 0, gov)
                });
                covered_and_denied(&format!("{label} file"), |gov| {
                    let mut rejected = None;
                    let decoded = decode_verified_c_file_admitted(row, limits, &mut 0, &mut rejected, gov)?;
                    Ok((decoded, rejected))
                });
                let source = covered(&format!("{label} edit source"), None, |gov| {
                    decode_c_parsed_admitted(&row.parsed_payload, usize::MAX, usize::MAX, &mut 0, gov, true)
                }).unwrap();
                let denied = covered(&format!("{label} edit source tight"), Some(source.peak_transient - 1), |gov| {
                    decode_c_parsed_admitted(&row.parsed_payload, usize::MAX, usize::MAX, &mut 0, gov, true)
                });
                assert!(matches!(denied, Err(crate::ir_cache::CompactCacheLoadError::Resource(crate::resource::ResourceBudgetError::WorkingBudgetExceeded { .. }))),
                    "{label}: source decode denial is a genuine budget failure, got {denied:?}");
            }
        }
    }
}
