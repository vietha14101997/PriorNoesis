//! Bounded Phase 2B.5-CPP: C++ TU/namespace/class/linkage resolver, incremental builder,
//! and lossless `CPPIRV` v1 cache codec.
//! Independent of `c_ir.rs` and `c_lang.rs`.

use crate::compact_ir::PartitionEdge;
use crate::cc_preproc::{
    is_cpp_candidate_path, is_cpp_header_path, is_cpp_source_admitted, normalize_cc_rel_path,
    resolve_relative_include_path, CPP_ADMISSION_RULE_VER,
};
use crate::cpp_lang::{
    cpp_module_canonical_key, extract_cpp_file_with_parser, new_cpp_parser,
    parse_qualified_parts, recompute_cpp_provider_fp, recompute_cpp_resolution_fp, CppAccess,
    CppBaseSpec, CppCallArg, CppCallKind, CppCallSite, CppClassInfo, CppFileExtraction,
    CppFuncDeclInfo, CppFuncDefInfo, CppIncludeKind, CppIncludeSite, CppNonFuncDeclInfo,
    CppNsAliasInfo, CppParseStatus, CppScalarType, CppSigStatus, CppSymbol, CppTopLevelItem,
    CppType, CppTypeAliasInfo, CppUsingDeclInfo, CppUsingDirectiveInfo,
};
#[cfg(any(test, feature = "compact-test-support"))]
use crate::ir::GraphIr;
use crate::ir::{
    EdgeProvenanceKind, FileIrSummary, IncrementalUpdateReport, InvalidationReason,
    IrIdentityStability, IrInvariantError, IrResolutionCompleteness,
    NodeIdentityKind, ReverseDependencyIndex, UnresolvedRefKind, UnresolvedRefReason,
    UnresolvedReference,
};
use crate::ir_cache::{ExportedPartitionFile, HydratedPartitionFile, IrCacheError};
use crate::export_index::SummaryLookup;
use crate::partition_driver::{DependencyKeyRows, DependencyKeySet, ResolverOutputAdmission, ResolverVec};
use crate::resource::{ResourceBudgetError, ResourceGovernor};
use crate::{Confidence, FileCapability, RelationKind};
use priornoesis_symbol::{Fingerprint, SymbolKey};
use std::collections::{BTreeMap, BTreeSet};

pub const CPP_IR_CACHE_MAGIC: &[u8; 8] = b"CPPIRV\0\0";
pub const CPP_IR_CACHE_FORMAT_VER: u32 = 2;
pub const CPP_IR_CACHE_HEADER_LEN: usize = 12;

fn cpp_capability(parse_status: CppParseStatus, unresolved_references: u32) -> FileCapability {
    let is_unavail = matches!(parse_status, CppParseStatus::Error | CppParseStatus::Unavailable);
    FileCapability {
        language: "cpp".to_string(),
        analysis_tier: 1,
        parse_status: parse_status.as_str().to_string(),
        symbol_resolution: if is_unavail {
            "unavailable".to_string()
        } else {
            "ast_v2_local".to_string()
        },
        call_graph: if is_unavail {
            "unavailable".to_string()
        } else {
            "cpp_ast_v2_cross_file".to_string()
        },
        unresolved_references,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct PerFileResolution<E = Vec<PartitionEdge>, U = Vec<UnresolvedReference>, D = BTreeSet<String>> {
    file_summary: Option<FileIrSummary>,
    nodes: Vec<CppNodeDto>,
    edges: E,
    unresolved: U,
    deps: D,
    waiters: D,
}

#[derive(Debug, Clone)]
#[cfg(any(test, feature = "compact-test-support"))]
pub struct CppGraphBuilder {
    raw_sources: BTreeMap<String, Vec<u8>>,
    extractions: BTreeMap<String, CppFileExtraction>,
    known_rejected_headers: BTreeSet<String>,
    rejected_inventory_known: bool,
    per_file: BTreeMap<String, PerFileResolution>,
    graph: GraphIr,
    rdeps: ReverseDependencyIndex,
}

#[cfg(any(test, feature = "compact-test-support"))]
impl CppGraphBuilder {
    pub fn build_from_sources(sources: &BTreeMap<String, Vec<u8>>) -> Self {
        Self::build_from_sources_with_rejected_headers(sources, &BTreeSet::new())
    }

    pub(crate) fn build_from_sources_with_rejected_headers(
        sources: &BTreeMap<String, Vec<u8>>,
        rejected_headers: &BTreeSet<String>,
    ) -> Self {
        let mut raw_sources = BTreeMap::new();
        let mut extractions = BTreeMap::new();
        let mut known_rejected_headers = BTreeSet::new();

        for raw_rej in rejected_headers {
            let norm = normalize_cc_rel_path(raw_rej);
            if is_cpp_header_path(&norm) {
                known_rejected_headers.insert(norm);
            }
        }

        let mut parser = new_cpp_parser();
        for (raw_rel, bytes) in sources {
            let rel = normalize_cc_rel_path(raw_rel);
            if !is_cpp_candidate_path(&rel) {
                continue;
            }
            if !is_cpp_source_admitted(&rel, bytes) {
                if is_cpp_header_path(&rel) {
                    known_rejected_headers.insert(rel);
                }
                continue;
            }
            known_rejected_headers.remove(&rel);
            raw_sources.insert(rel.clone(), bytes.clone());
            extractions.insert(
                rel.clone(),
                extract_cpp_file_with_parser(parser.as_mut(), &rel, bytes),
            );
        }

        let mut builder = Self {
            raw_sources,
            extractions,
            known_rejected_headers,
            rejected_inventory_known: true,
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
        self.apply_changes_with_rejected_headers(updated_sources, removed_sources, None, |_, _| {
            Ok(())
        })
    }

    pub(crate) fn apply_changes_with_staged_check<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        staged_check: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        self.apply_changes_with_rejected_headers(updated_sources, removed_sources, None, staged_check)
    }

    pub(crate) fn apply_changes_with_rejected_headers<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        explicit_rejected_headers: Option<&BTreeSet<String>>,
        staged_check: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        let prev_extractions = self.extractions.clone();
        let prev_raw_sources = self.raw_sources.clone();
        let prev_rejected = self.known_rejected_headers.clone();
        let prev_rejected_known = self.rejected_inventory_known;
        let prev_per_file = self.per_file.clone();
        let prev_graph = self.graph.clone();
        let prev_rdeps = self.rdeps.clone();

        let mut report = IncrementalUpdateReport::default();
        let mut removed_set = BTreeSet::new();
        let mut updated_map = BTreeMap::new();

        for raw_r in removed_sources {
            let norm = normalize_cc_rel_path(raw_r);
            if is_cpp_candidate_path(&norm) {
                removed_set.insert(norm);
            }
        }
        for (raw_u, bytes) in updated_sources {
            let norm = normalize_cc_rel_path(raw_u);
            if is_cpp_candidate_path(&norm) {
                updated_map.insert(norm, bytes.clone());
            }
        }

        if explicit_rejected_headers.is_none()
            && !self.rejected_inventory_known
            && self.extractions.is_empty()
            && updated_map
                .iter()
                .any(|(r, b)| is_cpp_source_admitted(r, b))
        {
            return Err(IrInvariantError::DanglingEdgeSource {
                src: "cannot create C++ partition via delta-only apply_changes on hydrated builder with unknown rejected-header inventory".to_string(),
            });
        }

        if let Some(explicit) = explicit_rejected_headers {
            self.known_rejected_headers.clear();
            for raw_r in explicit {
                let norm = normalize_cc_rel_path(raw_r);
                if is_cpp_header_path(&norm) {
                    self.known_rejected_headers.insert(norm);
                }
            }
            self.rejected_inventory_known = true;
        } else {
            for r in &removed_set {
                self.known_rejected_headers.remove(r);
            }
        }

        let mut parser_opt = None;
        for r in &removed_set {
            if !updated_map.contains_key(r) && self.extractions.remove(r).is_some() {
                self.raw_sources.remove(r);
                self.per_file.remove(r);
                report.removed_files.insert(r.clone());
                report.invalidations.push(crate::ir::FileInvalidationRecord {
                    file: r.clone(),
                    reasons: [InvalidationReason::FileDeleted].into_iter().collect(),
                });
            }
        }

        for (rel, bytes) in &updated_map {
            let admitted = is_cpp_source_admitted(rel, bytes);
            if !admitted {
                if explicit_rejected_headers.is_none() && is_cpp_header_path(rel) {
                    self.known_rejected_headers.insert(rel.clone());
                }
                if self.extractions.remove(rel).is_some() {
                    self.raw_sources.remove(rel);
                    self.per_file.remove(rel);
                    report.removed_files.insert(rel.clone());
                    report.invalidations.push(crate::ir::FileInvalidationRecord {
                        file: rel.clone(),
                        reasons: [InvalidationReason::FileDeleted].into_iter().collect(),
                    });
                }
                continue;
            }
            self.known_rejected_headers.remove(rel);
            let new_b3 = hex::encode(blake3::hash(bytes).as_bytes());
            if let Some(existing) = self.extractions.get(rel) {
                if existing.content_blake3 == new_b3 {
                    self.raw_sources.insert(rel.clone(), bytes.clone());
                    continue;
                }
            }
            if parser_opt.is_none() {
                parser_opt = new_cpp_parser();
                if parser_opt.is_some() {
                    report.parser_init_count += 1;
                }
            }
            let was_existing = self.extractions.contains_key(rel);
            let ext = extract_cpp_file_with_parser(parser_opt.as_mut(), rel, bytes);
            self.raw_sources.insert(rel.clone(), bytes.clone());
            self.extractions.insert(rel.clone(), ext);
            report.parsed_file_count += 1;
            report.parse_call_count += 1;
            report.reparsed_files.insert(rel.clone());
            report.invalidations.push(crate::ir::FileInvalidationRecord {
                file: rel.clone(),
                reasons: [if was_existing {
                    InvalidationReason::FileContentChanged
                } else {
                    InvalidationReason::FileAdded
                }]
                .into_iter()
                .collect(),
            });
        }

        let rej_changed = self.known_rejected_headers != prev_rejected;
        if report.reparsed_files.is_empty() && report.removed_files.is_empty() && !rej_changed {
            let n = self.extractions.len() as u64;
            report.parse_reused_file_count = n;
            report.fully_reused_file_count = n;
            report.unchanged_reused_files = self.extractions.keys().cloned().collect();
            return Ok(report);
        }

        // Conservative full-partition re-resolution guarantees exact Cold == Incremental == Hydrated equality.
        report.conservative_fallback_triggered = true;
        self.resolve_all_files();
        self.rebuild_graph_ir();

        for rel in self.extractions.keys() {
            report.resolved_file_count += 1;
            report.reresolved_files.insert(rel.clone());
            if !report.reparsed_files.contains(rel) {
                report.parse_reused_file_count += 1;
            }
        }

        if let Err(err) = self
            .graph
            .validate_invariants()
            .and_then(|()| staged_check(&self.graph, &report))
        {
            self.extractions = prev_extractions;
            self.raw_sources = prev_raw_sources;
            self.known_rejected_headers = prev_rejected;
            self.rejected_inventory_known = prev_rejected_known;
            self.per_file = prev_per_file;
            self.graph = prev_graph;
            self.rdeps = prev_rdeps;
            return Err(err);
        }

        Ok(report)
    }

    fn resolve_all_files(&mut self) {
        self.per_file.clear();
        if self.extractions.is_empty() {
            return;
        }

        let ctx = GlobalCppContext::build(&self.extractions, &self.known_rejected_headers, None, None)
            .expect("compatibility TU has no budget admission");
        let includers = collect_header_includers(&ctx, None)
            .expect("compatibility TU has no budget admission");
        for (path, ext) in &self.extractions {
            let mut file = resolve_single_file(path, ext, &ctx, true, None)
                .expect("compatibility resolver has no budget admission");
            if ext.is_header {
                filter_header_relationships(ext, &mut file, includers.get(path), &ctx, None)
                    .expect("compatibility resolver has no budget admission");
            }
            self.per_file.insert(path.clone(), PerFileResolution {
                nodes: file.nodes,
                edges: file.edges.into_unmetered_rows(),
                unresolved: file.unresolved.into_unmetered_rows(),
                deps: file.deps.into_unmetered_keys(),
                waiters: file.waiters.into_unmetered_keys(),
                file_summary: file.file_summary,
            });
        }
    }

    fn rebuild_graph_ir(&mut self) {
        let mut graph = GraphIr::default();
        for (rel, res) in &self.per_file {
            if let Some(ref sum) = res.file_summary {
                graph.files.insert(rel.clone(), sum.clone());
            }
            for node in &res.nodes {
                graph.nodes.insert(node.canonical_key.clone(), std::sync::Arc::new(node.compact_fields().to_legacy_node(&node.file_path)));
            }
            for edge in &res.edges {
                graph.edges.insert(std::sync::Arc::new(edge.to_legacy_edge()));
            }
            for unres in &res.unresolved {
                graph.unresolved_references.insert(std::sync::Arc::new(unres.clone()));
            }
            if !res.deps.is_empty() {
                graph
                    .dependencies
                    .forward_deps
                    .insert(rel.clone(), res.deps.clone());
            }
            for wk in &res.waiters {
                graph
                    .dependencies
                    .unresolved_module_waiters
                    .entry(wk.clone())
                    .or_default()
                    .insert(rel.clone());
            }
        }
        graph.dependencies.rebuild_from_forward();
        self.rdeps = graph.dependencies.clone();
        self.graph = graph;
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

        validate_cpp_cache_headers(entries.iter().copied())?;

        let mut expected_rejected_headers: Option<BTreeSet<String>> = None;

        for entry in entries {
            let (ext, res) = decode_verified_cpp_file(
                entry, max_blob_bytes, max_total_bytes, decoded_acc, &mut expected_rejected_headers,
            )?;
            extractions.insert(entry.rel_path.clone(), ext);
            per_file.insert(entry.rel_path.clone(), res);
        }

        let mut builder = Self {
            raw_sources: BTreeMap::new(),
            extractions,
            known_rejected_headers: expected_rejected_headers.unwrap_or_default(),
            rejected_inventory_known: !entries.is_empty(),
            per_file,
            graph: GraphIr::default(),
            rdeps: ReverseDependencyIndex::default(),
        };
        builder.rebuild_graph_ir();
        builder.graph.validate_invariants()?;
        Ok(builder)
    }

    #[cfg(test)]
    pub(crate) fn decode_cpp_parsed_dto_for_test(bytes: &[u8]) -> CppFileExtractDto {
        let (_, payload) = inspect_cpp_header(bytes).unwrap();
        decode_rkyv::<CppFileExtractDto>(payload).unwrap()
    }

    #[cfg(test)]
    pub(crate) fn encode_cpp_parsed_dto_for_test(dto: &CppFileExtractDto) -> Vec<u8> {
        let body = encode_rkyv(dto).unwrap();
        let mut out = Vec::with_capacity(CPP_IR_CACHE_HEADER_LEN + body.len());
        out.extend_from_slice(CPP_IR_CACHE_MAGIC);
        out.extend_from_slice(&CPP_IR_CACHE_FORMAT_VER.to_le_bytes());
        out.extend_from_slice(&body);
        out
    }
}

// ---------------------------------------------------------------------------
// Global workspace index & TU resolution
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ProviderDefEntry<'a> {
    file: &'a str,
    def: &'a CppFuncDefInfo,
    provider_tu_clean: bool,
    linkage_conflict: bool,
}

struct CppProviderRows<T> {
    rows: Vec<T>,
    _admission: Option<crate::resource::AdmissionGuard>,
}

impl<T> CppProviderRows<T> {
    fn new(
        count: usize, governor: Option<&ResourceGovernor>, resource: &'static str,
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

type CppDefinitions<'a> = CppProviderRows<(usize, ProviderDefEntry<'a>)>;

impl<'a> CppDefinitions<'a> {
    fn push(&mut self, entry: ProviderDefEntry<'a>) {
        self.rows.push((self.rows.len(), entry));
    }

    fn get(
        &self, compare: impl Fn(&CppFuncDefInfo) -> std::cmp::Ordering,
    ) -> Option<&[(usize, ProviderDefEntry<'a>)]> {
        let start = self.rows.partition_point(|(_, entry)| compare(entry.def).is_lt());
        let count = self.rows[start..].partition_point(|(_, entry)| compare(entry.def).is_eq());
        (count != 0).then_some(&self.rows[start..start + count])
    }
}

#[allow(clippy::type_complexity)]
struct GlobalCppContext<'a> {
    extractions: &'a dyn SummaryLookup<CppFileExtraction>,
    admitted_headers: BTreeSet<String>,
    rejected_headers: &'a BTreeSet<String>,
    /// External-linkage physical free function definitions from `.cpp` TUs keyed by `(ns_scope, name)`.
    ext_free_defs: CppDefinitions<'a>,
    /// External-linkage physical member definitions from `.cpp` TUs keyed by `(ns_scope, class_chain, name)`.
    ext_member_defs: CppDefinitions<'a>,
    ordinal_symbols: Option<&'a dyn SummaryLookup<compact_driver::OrdinalKeys>>,
    query_cohorts: CppProviderRows<(&'a str, usize)>,
}

impl<'a> GlobalCppContext<'a> {
    #[allow(clippy::type_complexity)]
    fn build(
        extractions: &'a dyn SummaryLookup<CppFileExtraction>,
        rejected_headers: &'a BTreeSet<String>,
        ordinal_symbols: Option<&'a dyn SummaryLookup<compact_driver::OrdinalKeys>>,
        mut governor: Option<&mut ResourceGovernor>,
    ) -> Result<Self, ResourceBudgetError> {
        let admitted_headers = extractions.iter_items().filter(|(_, ext)| ext.is_header)
            .map(|(path, _)| path.clone()).collect();

        let exact = governor.as_deref().filter(|owner| owner.uses_exact_vec_layouts()).cloned();
        let exact = exact.as_ref();
        let mut free = 0;
        let mut members = 0;
        if exact.is_some() {
            for (_, ext) in extractions.iter_items().filter(|(_, ext)| !ext.is_header) {
                for item in &ext.items {
                    if let CppTopLevelItem::FuncDef(definition) = item {
                        if definition.is_method {
                            members = crate::partition_driver::add_work(members, 1, "cpp-provider-member-rows")?;
                        } else {
                            free = crate::partition_driver::add_work(free, 1, "cpp-provider-free-rows")?;
                        }
                    }
                }
            }
        }
        let mut ext_free_defs = CppDefinitions::new(free, exact, "cpp-provider-free-rows")?;
        let mut ext_member_defs = CppDefinitions::new(members, exact, "cpp-provider-member-rows")?;

        for (rel, ext) in extractions.iter_items() {
            if ext.is_header {
                // R03-C: Header definitions are only visible when included in a TU, never globally.
                continue;
            }
            let _working = governor.as_mut().map(|gov| {
                compact_driver::admit_tu(rel, extractions, &admitted_headers, rejected_headers, gov)
            }).transpose()?;
            let tu = collect_tu_closure_raw(
                rel,
                extractions,
                &admitted_headers,
                rejected_headers,
            );
            let provider_tu_clean = !ext.has_parse_errors
                && !ext.has_unsupported_preproc
                && !tu.tainted_tous_wide
                && tu.earliest_unavailable_byte.is_none();
            let ordered = collect_tu_ordered_items_raw(
                rel,
                ext,
                extractions,
                &admitted_headers,
                rejected_headers,
            );

            for item in &ext.items {
                if let CppTopLevelItem::FuncDef(fd) = item {
                    let effective_internal = fd.is_internal_linkage
                        || ordered.iter().any(|oi| match oi.item {
                            CppTopLevelItem::FuncDecl(d) => {
                                d.is_method == fd.is_method
                                    && d.ns_scope == fd.ns_scope
                                    && d.owner_class_chain == fd.owner_class_chain
                                    && d.name == fd.name
                                    && d.is_internal_linkage
                            }
                            CppTopLevelItem::FuncDef(d) => {
                                d.is_method == fd.is_method
                                    && d.ns_scope == fd.ns_scope
                                    && d.owner_class_chain == fd.owner_class_chain
                                    && d.name == fd.name
                                    && d.is_internal_linkage
                            }
                            _ => false,
                        });
                    if effective_internal {
                        continue;
                    }
                    let linkage_conflict = ordered.iter().any(|oi| match oi.item {
                        CppTopLevelItem::FuncDecl(d) => {
                            d.is_method == fd.is_method
                                && d.ns_scope == fd.ns_scope
                                && d.owner_class_chain == fd.owner_class_chain
                                && d.name == fd.name
                                && d.is_extern_c != fd.is_extern_c
                        }
                        CppTopLevelItem::FuncDef(d) => {
                            d.is_method == fd.is_method
                                && d.ns_scope == fd.ns_scope
                                && d.owner_class_chain == fd.owner_class_chain
                                && d.name == fd.name
                                && d.is_extern_c != fd.is_extern_c
                        }
                        _ => false,
                    });
                    let entry = ProviderDefEntry {
                        file: rel.as_str(),
                        def: fd,
                        provider_tu_clean,
                        linkage_conflict,
                    };
                    if fd.is_method {
                        ext_member_defs.push(entry);
                    } else {
                        ext_free_defs.push(entry);
                    }
                }
            }
        }

        ext_free_defs.rows.sort_unstable_by(|(left_ordinal, left), (right_ordinal, right)| {
            (&left.def.ns_scope, &left.def.name).cmp(&(&right.def.ns_scope, &right.def.name))
                .then_with(|| left_ordinal.cmp(right_ordinal))
        });
        ext_member_defs.rows.sort_unstable_by(|(left_ordinal, left), (right_ordinal, right)| {
            (&left.def.ns_scope, &left.def.owner_class_chain, &left.def.name)
                .cmp(&(&right.def.ns_scope, &right.def.owner_class_chain, &right.def.name))
                .then_with(|| left_ordinal.cmp(right_ordinal))
        });
        let query_cohorts = if ordinal_symbols.is_some() {
            compact_driver::query_cohorts(&ext_free_defs, &ext_member_defs, exact)?
        } else {
            CppProviderRows::new(0, None, "cpp-provider-query-cohorts")?
        };
        Ok(Self {
            extractions, admitted_headers, rejected_headers, ext_free_defs, ext_member_defs,
            ordinal_symbols, query_cohorts,
        })
    }

    fn external_free(&self, namespace: &[String], name: &str) -> Option<impl Iterator<Item = &ProviderDefEntry<'a>> + '_> {
        self.ext_free_defs.get(|def| (def.ns_scope.as_slice(), def.name.as_str()).cmp(&(namespace, name)))
            .map(|rows| rows.iter().map(|(_, entry)| entry))
    }

    fn external_members(
        &self, namespace: &[String], owner: &[String], name: &str,
    ) -> Option<impl Iterator<Item = &ProviderDefEntry<'a>> + '_> {
        self.ext_member_defs.get(|def| {
            (def.ns_scope.as_slice(), def.owner_class_chain.as_slice(), def.name.as_str())
                .cmp(&(namespace, owner, name))
        }).map(|rows| rows.iter().map(|(_, entry)| entry))
    }

    fn query_cohort(&self, name: &str) -> usize {
        self.query_cohorts.rows.binary_search_by_key(&name, |(key, _)| *key)
            .ok().map_or(0, |index| self.query_cohorts.rows[index].1)
    }

}

fn competing_headers<'a>(
    raw_inc: &'a str,
    admitted_headers: &'a BTreeSet<String>,
    rejected_headers: &'a BTreeSet<String>,
) -> impl Iterator<Item = &'a str> + Clone {
    let filename = raw_inc.rsplit(['/', '\\']).next().unwrap_or(raw_inc);
    admitted_headers.union(rejected_headers).map(String::as_str)
        .filter(move |path| path.rsplit('/').next().unwrap_or(path) == filename)
}

enum IncludeResolve {
    Admitted(String),
    Rejected(String),
    Ambiguous,
    Missing(String),
    Unsupported,
}

fn resolve_include_target_raw(
    from_file: &str,
    inc: &CppIncludeSite,
    admitted_headers: &BTreeSet<String>,
    rejected_headers: &BTreeSet<String>,
) -> IncludeResolve {
    if inc.kind != CppIncludeKind::Quoted {
        return match inc.kind {
            CppIncludeKind::Angle => IncludeResolve::Missing(inc.raw_text.clone()),
            _ => IncludeResolve::Unsupported,
        };
    }
    let Some(rel_cand) = resolve_relative_include_path(from_file, &inc.raw_text) else {
        return IncludeResolve::Unsupported;
    };
    if !is_cpp_header_path(&rel_cand) {
        return IncludeResolve::Missing(inc.raw_text.clone());
    }
    if competing_headers(&inc.raw_text, admitted_headers, rejected_headers).take(2).count() > 1 {
        return IncludeResolve::Ambiguous;
    }
    if admitted_headers.contains(&rel_cand) {
        IncludeResolve::Admitted(rel_cand)
    } else if rejected_headers.contains(&rel_cand) {
        IncludeResolve::Rejected(rel_cand)
    } else {
        IncludeResolve::Missing(rel_cand)
    }
}

fn resolve_include_target(from_file: &str, inc: &CppIncludeSite, ctx: &GlobalCppContext<'_>) -> IncludeResolve {
    resolve_include_target_raw(from_file, inc, &ctx.admitted_headers, ctx.rejected_headers)
}

#[derive(Default)]
struct TuClosure {
    included_headers_order: Vec<String>,
    all_referenced_headers: BTreeSet<String>,
    earliest_unavailable_byte: Option<usize>,
    visible_macros: BTreeSet<String>,
    active_guards: BTreeMap<String, Vec<String>>,
    tainted_tous_wide: bool,
}

fn collect_tu_closure(
    root_path: &str,
    extractions: &dyn SummaryLookup<CppFileExtraction>,
    ctx: &GlobalCppContext<'_>,
) -> TuClosure {
    collect_tu_closure_raw(root_path, extractions, &ctx.admitted_headers, ctx.rejected_headers)
}

fn collect_tu_closure_raw(
    root_path: &str,
    extractions: &dyn SummaryLookup<CppFileExtraction>,
    admitted_headers: &BTreeSet<String>,
    rejected_headers: &BTreeSet<String>,
) -> TuClosure {
    let mut out = TuClosure::default();
    let mut visited = BTreeSet::new();
    let mut stack = BTreeSet::new();
    visited.insert(root_path.to_string());
    stack.insert(root_path.to_string());

    #[allow(clippy::too_many_arguments)]
    fn dfs(
        cur_path: &str,
        is_root: bool,
        root_inc_byte: Option<usize>,
        extractions: &dyn SummaryLookup<CppFileExtraction>,
        admitted_headers: &BTreeSet<String>,
        rejected_headers: &BTreeSet<String>,
        visited: &mut BTreeSet<String>,
        stack: &mut BTreeSet<String>,
        out: &mut TuClosure,
    ) {
        let Some(ext) = extractions.get(cur_path) else {
            return;
        };
        if ext.has_parse_errors || ext.has_unsupported_preproc {
            out.tainted_tous_wide = true;
            if let Some(rb) = root_inc_byte {
                out.earliest_unavailable_byte = Some(
                    out.earliest_unavailable_byte
                        .map_or(rb, |prev| prev.min(rb)),
                );
            }
        }
        for m in &ext.defined_macros {
            out.visible_macros.insert(m.clone());
        }
        for m in &ext.undefd_macros {
            out.visible_macros.insert(m.clone());
        }
        for c in &ext.conditional_idents {
            out.visible_macros.insert(c.clone());
        }
        if let Some(ref g) = ext.canonical_guard_macro {
            if out.visible_macros.contains(g) || out.active_guards.contains_key(g) {
                // R01-B: Duplicate guard owners or already-defined guard macro taints TU.
                out.tainted_tous_wide = true;
            }
            out.active_guards
                .entry(g.clone())
                .or_default()
                .push(cur_path.to_string());
        }

        for inc in &ext.includes {
            let eff_byte = if is_root { Some(inc.start_byte) } else { root_inc_byte };
            if let IncludeResolve::Admitted(ref target) =
                resolve_include_target_raw(cur_path, inc, admitted_headers, rejected_headers)
            {
                out.all_referenced_headers.insert(target.clone());
            }
            if inc.is_conditional {
                out.tainted_tous_wide = true;
                if let Some(eb) = eff_byte {
                    out.earliest_unavailable_byte =
                        Some(out.earliest_unavailable_byte.map_or(eb, |p| p.min(eb)));
                }
                continue;
            }
            match resolve_include_target_raw(cur_path, inc, admitted_headers, rejected_headers) {
                IncludeResolve::Admitted(target) => {
                    if stack.contains(&target) {
                        out.tainted_tous_wide = true;
                        if let Some(eb) = eff_byte {
                            out.earliest_unavailable_byte =
                                Some(out.earliest_unavailable_byte.map_or(eb, |p| p.min(eb)));
                        }
                        continue;
                    }
                    if visited.insert(target.clone()) {
                        stack.insert(target.clone());
                        out.included_headers_order.push(target.clone());
                        dfs(
                            &target,
                            false,
                            eff_byte,
                            extractions,
                            admitted_headers,
                            rejected_headers,
                            visited,
                            stack,
                            out,
                        );
                        stack.remove(&target);
                    }
                }
                _ => {
                    if let Some(eb) = eff_byte {
                        out.earliest_unavailable_byte =
                            Some(out.earliest_unavailable_byte.map_or(eb, |p| p.min(eb)));
                    }
                }
            }
        }
    }

    dfs(
        root_path,
        true,
        None,
        extractions,
        admitted_headers,
        rejected_headers,
        &mut visited,
        &mut stack,
        &mut out,
    );

    // R01-A: Consume lexical `referenced_idents` across root TU and all included headers:
    // if any active guard macro spelling appears in any file's lexical ident/keyword inventory,
    // taint the TU conservatively.
    if !out.active_guards.is_empty() {
        let mut all_tu_files = Vec::with_capacity(1 + out.included_headers_order.len());
        all_tu_files.push(root_path);
        for h in &out.included_headers_order {
            all_tu_files.push(h.as_str());
        }
        'guard_check: for g in out.active_guards.keys() {
            for f in &all_tu_files {
                if extractions
                    .get(*f)
                    .is_some_and(|fe| fe.referenced_idents.contains(g))
                {
                    out.tainted_tous_wide = true;
                    break 'guard_check;
                }
            }
        }
    }

    out
}

fn canonical_params_match(a: &[CppType], b: &[CppType]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .all(|(x, y)| x.strip_top_level_param_cv() == y.strip_top_level_param_cv())
}

fn sigs_compatible(a: &CppSigStatus, b: &CppSigStatus) -> bool {
    match (a, b) {
        (
            CppSigStatus::Supported {
                return_type: ra,
                params: pa,
                is_variadic: false,
                has_default_arg: false,
                is_const_method: ca,
                is_volatile_method: false,
                ref_qualifier: None,
            },
            CppSigStatus::Supported {
                return_type: rb,
                params: pb,
                is_variadic: false,
                has_default_arg: false,
                is_const_method: cb,
                is_volatile_method: false,
                ref_qualifier: None,
            },
        ) => ra == rb && ca == cb && canonical_params_match(pa, pb),
        _ => false,
    }
}

fn args_positively_match_params(args: &[CppCallArg], params: &[CppType]) -> bool {
    if args.len() != params.len() {
        return false;
    }
    for (arg, param) in args.iter().zip(params.iter()) {
        let CppType::Scalar { base: p_base, .. } = param.strip_top_level_param_cv() else {
            return false;
        };
        match arg {
            CppCallArg::ScalarLiteral(lit_base) => {
                if *lit_base != p_base {
                    return false;
                }
            }
            CppCallArg::ScalarIdent { ty, .. } => {
                let CppType::Scalar { base: a_base, .. } = ty.strip_top_level_param_cv() else {
                    return false;
                };
                if a_base != p_base {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

fn args_are_adl_free(args: &[CppCallArg]) -> bool {
    args.iter().all(|a| {
        matches!(
            a,
            CppCallArg::ScalarLiteral(_) | CppCallArg::ScalarIdent { .. }
        )
    })
}

fn check_guard_collision(
    call: &CppCallSite,
    tu: &TuClosure,
    ctx: &GlobalCppContext<'_>,
) -> bool {
    let mut tokens = Vec::new();
    if let Some(ref cn) = call.callee_name {
        tokens.push(cn.as_str());
    }
    for seg in &call.scope_segments {
        tokens.push(seg.as_str());
    }
    for arg in &call.args {
        if let CppCallArg::ScalarIdent { name, .. } | CppCallArg::NonScalarIdent { name, .. } = arg
        {
            tokens.push(name.as_str());
        }
    }
    for enc in &call.enclosing_call_targets {
        tokens.push(enc.as_str());
    }
    for tok in tokens {
        if tu.visible_macros.contains(tok) || tu.active_guards.contains_key(tok) {
            return true;
        }
        for hdr in &tu.included_headers_order {
            if let Some(hext) = ctx.extractions.get(hdr) {
                if let Some(ref g) = hext.canonical_guard_macro {
                    if g == tok {
                        return true;
                    }
                }
            }
        }
    }
    false
}

#[derive(Clone)]
#[allow(dead_code)]
enum CandItem<'a> {
    Decl(&'a str, &'a CppFuncDeclInfo),
    Def(&'a str, &'a CppFuncDefInfo),
}

impl<'a> CandItem<'a> {
    fn sig(&self) -> &'a CppSigStatus {
        match self {
            Self::Decl(_, d) => &d.sig,
            Self::Def(_, d) => &d.sig,
        }
    }
    fn is_blocked_spec(&self) -> bool {
        match self {
            Self::Decl(_, d) => {
                d.is_template
                    || d.is_conditional
                    || d.has_parse_error
                    || d.is_deleted
                    || d.is_defaulted
                    || d.is_pure_virtual
                    || d.has_unsupported_attr
                    || d.is_operator_or_special
            }
            Self::Def(_, d) => {
                d.is_template
                    || d.is_conditional
                    || d.has_parse_error
                    || d.has_unsupported_attr
                    || d.is_operator_or_special
                    || d.is_duplicate_in_file
            }
        }
    }
}

fn cpp_node_fields<'a>(
    ext: &'a CppFileExtraction,
    key: &'a str,
    symbol: Option<&'a crate::cpp_lang::CppSymbol>,
    fingerprint: Option<&'a str>,
) -> crate::compact_ir::CompactNodeFields<'a> {
    use crate::compact_ir::CompactNodeFields;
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
            identity_kind: symbol.identity_kind,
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
            has_parse_error: ext.has_parse_errors,
            ast_v2_fp: None,
            resolution_fp: &ext.resolution_fp,
            docstring: None,
        }
    }
}

fn cpp_declaration_nodes<'a>(rel_path: &'a str, ext: &'a CppFileExtraction) -> impl Iterator<Item = CppNodeDto> + 'a {
    let path = rel_path;
    std::iter::once(None)
        .chain(ext.symbols.iter().map(Some))
        .map(move |symbol| {
            let key = symbol.map(|symbol| symbol.key.to_canonical_string())
                .unwrap_or_else(|| cpp_module_canonical_key(path));
            let fingerprint = symbol.and_then(|symbol| symbol.fingerprint.as_ref())
                .map(|value| value.as_storage_string());
            let fields = cpp_node_fields(ext, &key, symbol, fingerprint.as_deref());
            CppNodeDto {
                file_path: path.to_owned(),
                module_name: fields.module_name.to_owned(),
                container: fields.container.map(str::to_owned),
                name: fields.name.to_owned(),
                qualified_name: fields.qualified_name.to_owned(),
                kind: fields.kind.to_owned(),
                start_line: fields.start_line,
                end_line: fields.end_line,
                is_module: fields.identity_kind == NodeIdentityKind::Module,
                is_type: false,
                is_durable: fields.identity_stability == IrIdentityStability::DurableCanonical,
                has_parse_error: fields.has_parse_error,
                resolution_fp: fields.resolution_fp.to_owned(),
                ast_v2_fp: fingerprint,
                canonical_key: key,
            }
        })
}

type CompactCppResolution = PerFileResolution<ResolverVec<PartitionEdge>, ResolverVec<UnresolvedReference>, DependencyKeySet>;

fn cpp_resolution_rows(
    mut output: Option<&mut ResolverOutputAdmission>,
) -> Result<CompactCppResolution, ResourceBudgetError> {
    Ok(PerFileResolution {
        nodes: Vec::new(),
        edges: ResolverVec::for_query(output.as_deref_mut(), "resolver-edges")?,
        unresolved: ResolverVec::for_query(output.as_deref_mut(), "resolver-unresolved")?,
        deps: DependencyKeySet::for_query(output.as_deref_mut(), "resolver-dependency-files")?,
        waiters: DependencyKeySet::for_query(output, "resolver-dependency-waiters")?,
        file_summary: None,
    })
}

fn resolve_single_file(
    rel_path: &str,
    ext: &CppFileExtraction,
    ctx: &GlobalCppContext<'_>,
    emit_declarations: bool,
    mut output: Option<&mut ResolverOutputAdmission>,
) -> Result<CompactCppResolution, ResourceBudgetError> {
    let include_owner = output.as_deref().map(ResolverOutputAdmission::governor)
        .filter(|governor| governor.uses_exact_vec_layouts()).cloned();
    let include_owner = include_owner.as_ref();
    let mut res = cpp_resolution_rows(output.as_deref_mut())?;
    let mod_ck = cpp_module_canonical_key(rel_path);
    let tu = collect_tu_closure(rel_path, ctx.extractions, ctx);

    if emit_declarations {
        res.nodes = cpp_declaration_nodes(rel_path, ext).collect();
    }

    let mut is_complete = !ext.has_parse_errors && !ext.has_unsupported_preproc && !tu.tainted_tous_wide;

    // Resolve includes
    for inc in &ext.includes {

        if inc.is_conditional {
            is_complete = false;
            res.unresolved.try_push(UnresolvedReference {
                file: rel_path.to_string(),
                enclosing_symbol: None,
                line: inc.line,
                kind: UnresolvedRefKind::Import,
                raw_target: inc.raw_text.clone(),
                reason: UnresolvedRefReason::MacroOrCfgUnsupported,
            })?;
            continue;
        }
        match resolve_include_target(rel_path, inc, ctx) {
            IncludeResolve::Admitted(target) => {
                res.deps.record(&[&target])?;
                res.edges.try_push(PartitionEdge::new(
                    mod_ck.clone(),
                    cpp_module_canonical_key(&target),
                    RelationKind::ImportsFrom,
                    EdgeProvenanceKind::RelativeImportModule,
                    rel_path,
                    inc.line,
                    vec![format!("#include \"{}\"", inc.raw_text)],
                ))?;
            }
            IncludeResolve::Rejected(target) => {
                is_complete = false;
                res.waiters.record(&["inc:", &target])?;
                res.unresolved.try_push(UnresolvedReference {
                    file: rel_path.to_string(),
                    enclosing_symbol: None,
                    line: inc.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: inc.raw_text.clone(),
                    reason: UnresolvedRefReason::UnsupportedBuildConfig {
                        detail: "included C++ header failed admission".to_string(),
                    },
                })?;
            }
            IncludeResolve::Ambiguous => {
                is_complete = false;
                let matches = competing_headers(&inc.raw_text, &ctx.admitted_headers, ctx.rejected_headers);
                let length = matches.clone().try_fold(0, |length, path| {
                    crate::partition_driver::add_work(length, path.len(), "cpp-include-candidate-text")
                })?;
                let mut governor = include_owner.cloned();
                let _text = governor.as_mut().map(|governor| {
                    crate::partition_driver::admit_working_set(governor, "cpp-include-candidate-text", &[(1, length)])
                }).transpose()?;
                let mut candidates = CppProviderRows::new(matches.clone().count(), include_owner, "cpp-include-candidate-rows")?;
                for path in matches {
                    if ctx.admitted_headers.contains(path) {
                        res.deps.record(&[path])?;
                    } else {
                        res.waiters.record(&["inc:", path])?;
                    }
                    let mut bytes = if include_owner.is_some() {
                        crate::resource::allocate_admitted_vec(path.len(), "compact-builder", "cpp-include-candidate-text")?
                    } else {
                        Vec::with_capacity(path.len())
                    };
                    bytes.extend_from_slice(path.as_bytes());
                    candidates.rows.push(String::from_utf8(bytes).expect("copied UTF-8 C++ header path"));
                }
                res.unresolved.try_push(UnresolvedReference {
                    file: rel_path.to_string(),
                    enclosing_symbol: None,
                    line: inc.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: inc.raw_text.clone(),
                    reason: UnresolvedRefReason::AmbiguousTarget { candidates: candidates.rows },
                })?;
            }
            IncludeResolve::Missing(target) => {
                is_complete = false;
                res.waiters.record(&["inc:", &target])?;
                res.unresolved.try_push(UnresolvedReference {
                    file: rel_path.to_string(),
                    enclosing_symbol: None,
                    line: inc.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: inc.raw_text.clone(),
                    reason: UnresolvedRefReason::ExternalOrMissingModule,
                })?;
            }
            IncludeResolve::Unsupported => {
                is_complete = false;
                res.unresolved.try_push(UnresolvedReference {
                    file: rel_path.to_string(),
                    enclosing_symbol: None,
                    line: inc.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: inc.raw_text.clone(),
                    reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                })?;
            }
        }
    }

    // Check include cycles explicitly
    let mut seen_cycle = BTreeSet::new();
    let mut stack_cycle = BTreeSet::new();
    seen_cycle.insert(rel_path.to_string());
    stack_cycle.insert(rel_path.to_string());
    for inc in &ext.includes {
        if let IncludeResolve::Admitted(t) = resolve_include_target(rel_path, inc, ctx) {
            if header_reaches_target(&t, rel_path, ctx, &mut BTreeSet::new()) {
                is_complete = false;
                res.unresolved.try_push(UnresolvedReference {
                    file: rel_path.to_string(),
                    enclosing_symbol: None,
                    line: inc.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: inc.raw_text.clone(),
                    reason: UnresolvedRefReason::ReExportCycle,
                })?;
            }
        }
    }

    // Build ordered visible items for this TU (headers before current file items after their include line)

    let ordered_items = collect_tu_ordered_items(rel_path, ext, ctx);

    // Resolve CPP-4 explicit single/direct inheritance (gated on TU completeness!)
    let tu_inherits_ok = !ext.has_parse_errors && !ext.has_unsupported_preproc && !tu.tainted_tous_wide;
    for item in &ext.items {
        if let CppTopLevelItem::Class(ci) = item {
            if !ci.has_body
                || ci.is_template
                || ci.is_conditional
                || ci.has_parse_error
                || ci.has_unsupported_base
            {
                continue;
            }
            if !tu_inherits_ok
                || tu
                    .earliest_unavailable_byte
                    .is_some_and(|eb| eb <= ci.start_byte)
            {
                is_complete = false;
                for base in &ci.bases {
                    res.unresolved.try_push(UnresolvedReference {
                        file: rel_path.to_string(),
                        enclosing_symbol: Some(ci.canonical_key.clone()),
                        line: ci.line,
                        kind: UnresolvedRefKind::Inheritance,
                        raw_target: base.raw_name.clone(),
                        reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                    })?;
                }
                continue;
            }
            for base in &ci.bases {

                match resolve_class_in_tu(
                    &base.raw_name,
                    &ci.ns_scope,
                    rel_path,
                    ci.start_byte,
                    None,
                    &ordered_items,
                    ctx,
                ) {
                    ClassLookup::Unique(target_file, target_ci, _) => {
                        if target_ci.canonical_key != ci.canonical_key {
                            if !cpp_ck_is_durable(target_file, &target_ci.canonical_key, ctx) {
                                is_complete = false;
                                res.unresolved.try_push(UnresolvedReference {
                                    file: rel_path.to_string(),
                                    enclosing_symbol: Some(ci.canonical_key.clone()),
                                    line: ci.line,
                                    kind: UnresolvedRefKind::Inheritance,
                                    raw_target: base.raw_name.clone(),
                                    reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                                        candidates: vec![target_ci.canonical_key.clone()],
                                    },
                                })?;
                            } else {
                                if target_file != rel_path {
                                    res.deps.record(&[target_file])?;
                                }
                                res.edges.try_push(PartitionEdge::new(
                                    ci.canonical_key.clone(),
                                    target_ci.canonical_key.clone(),
                                    RelationKind::Inherits,
                                    EdgeProvenanceKind::ExplicitClassBase,
                                    rel_path,
                                    ci.line,
                                    vec![format!("{} : {}", ci.name, base.raw_name)],
                                ))?;
                            }
                        }
                    }
                    ClassLookup::Ambiguous(cands) => {
                        is_complete = false;
                        res.unresolved.try_push(UnresolvedReference {
                            file: rel_path.to_string(),
                            enclosing_symbol: Some(ci.canonical_key.clone()),
                            line: ci.line,
                            kind: UnresolvedRefKind::Inheritance,
                            raw_target: base.raw_name.clone(),
                            reason: UnresolvedRefReason::AmbiguousTarget { candidates: cands },
                        })?;
                    }
                    ClassLookup::NotFound => {
                        is_complete = false;
                        res.waiters.record(&["sym:", &base.raw_name])?;
                        res.unresolved.try_push(UnresolvedReference {
                            file: rel_path.to_string(),
                            enclosing_symbol: Some(ci.canonical_key.clone()),
                            line: ci.line,
                            kind: UnresolvedRefKind::Inheritance,
                            raw_target: base.raw_name.clone(),
                            reason: UnresolvedRefReason::UnboundName,
                        })?;
                    }
                }
            }
        }
    }

    // Resolve calls
    for call in &ext.calls {

        let _query = output.as_mut().map(|output| compact_driver::admit_call_query(output, call, ctx)).transpose()?;
        resolve_call_site(rel_path, ext, call, &tu, &ordered_items, ctx, &mut res, &mut is_complete)?;
    }

    res.unresolved.sort_and_dedup();

    let summary = FileIrSummary {
        rel_path: rel_path.to_string(),
        module_name: ext.module_name.clone(),
        content_blake3: ext.content_blake3.clone(),
        body_fp: ext.body_fp.clone(),
        resolution_fp: ext.resolution_fp.clone(),
        resolution_completeness: if is_complete {
            IrResolutionCompleteness::Complete
        } else {
            IrResolutionCompleteness::ConservativeApproximate
        },
        has_wildcard_import: false,
        parse_error_count: ext.parse_error_count,
        capability: cpp_capability(ext.parse_status, res.unresolved.len() as u32),
    };
    res.file_summary = Some(summary);
    Ok(res)
}

fn cpp_ck_is_durable(target_file: &str, target_ck: &str, ctx: &GlobalCppContext<'_>) -> bool {
    if target_ck.ends_with("::<module>#module") {
        return true;
    }
    if let Some(symbols) = ctx.ordinal_symbols {
        return !symbols.get(target_file).is_some_and(|keys| keys.contains(target_ck));
    }
    ctx.extractions
        .get(target_file)
        .and_then(|fe| {
            fe.symbols
                .iter()
                .find(|s| s.key.to_canonical_string() == target_ck)
        })
        .is_none_or(|s| s.identity_stability == IrIdentityStability::DurableCanonical)
}

fn header_reaches_target(
    cur: &str,
    target: &str,
    ctx: &GlobalCppContext<'_>,
    visited: &mut BTreeSet<String>,
) -> bool {
    if cur == target {
        return true;
    }
    if !visited.insert(cur.to_string()) {
        return false;
    }
    let Some(ext) = ctx.extractions.get(cur) else {
        return false;
    };
    for inc in &ext.includes {
        if let IncludeResolve::Admitted(next) = resolve_include_target(cur, inc, ctx) {
            if header_reaches_target(&next, target, ctx, visited) {
                return true;
            }
        }
    }
    false
}

struct OrderedTuItem<'a> {
    file: &'a str,
    root_order_byte: usize,
    ordinal: usize,
    item: &'a CppTopLevelItem,
}

fn item_start_byte(it: &CppTopLevelItem) -> usize {
    match it {
        CppTopLevelItem::Class(c) => c.start_byte,
        CppTopLevelItem::TypeAlias(a) => a.start_byte,
        CppTopLevelItem::FuncDecl(d) => d.start_byte,
        CppTopLevelItem::FuncDef(d) => d.start_byte,
        CppTopLevelItem::UsingDirective(u) => u.start_byte,
        CppTopLevelItem::UsingDecl(u) => u.start_byte,
        CppTopLevelItem::NsAlias(a) => a.start_byte,
        CppTopLevelItem::NonFuncDecl(v) => v.start_byte,
        CppTopLevelItem::NamespaceDecl { start_byte, .. } => *start_byte,
        CppTopLevelItem::InlineNamespace { start_byte, .. } => *start_byte,
        CppTopLevelItem::UnsupportedPreprocOrStmt { start_byte, .. } => *start_byte,
        CppTopLevelItem::Include(i) => i.start_byte,
    }
}

fn collect_tu_ordered_items_raw<'a>(
    root_path: &'a str,
    root_ext: &'a CppFileExtraction,
    extractions: &'a dyn SummaryLookup<CppFileExtraction>,
    admitted_headers: &BTreeSet<String>,
    rejected_headers: &BTreeSet<String>,
) -> Vec<OrderedTuItem<'a>> {
    let mut out = Vec::new();
    let mut visited = BTreeSet::new();
    visited.insert(root_path.to_string());

    #[allow(clippy::too_many_arguments)]
    fn expand_header<'a>(
        hdr_path: &'a str,
        root_byte: usize,
        extractions: &'a dyn SummaryLookup<CppFileExtraction>,
        admitted_headers: &BTreeSet<String>,
        rejected_headers: &BTreeSet<String>,
        visited: &mut BTreeSet<String>,
        out: &mut Vec<OrderedTuItem<'a>>,
    ) {
        let Some(ext) = extractions.get(hdr_path) else {
            return;
        };
        for it in &ext.items {
            if let CppTopLevelItem::Include(inc) = it {
                if !inc.is_conditional {
                    if let IncludeResolve::Admitted(sub) =
                        resolve_include_target_raw(hdr_path, inc, admitted_headers, rejected_headers)
                    {
                        if visited.insert(sub.clone()) {
                            let sub_key = extractions.get_key_value(&sub).map(|(k, _)| k.as_str());
                            if let Some(sk) = sub_key {
                                expand_header(
                                    sk,
                                    root_byte,
                                    extractions,
                                    admitted_headers,
                                    rejected_headers,
                                    visited,
                                    out,
                                );
                            }
                        }
                    }
                }
            } else {
                let ordinal = out.len();
                out.push(OrderedTuItem {
                    file: hdr_path,
                    root_order_byte: root_byte,
                    ordinal,
                    item: it,
                });
            }
        }
    }

    for it in &root_ext.items {
        if let CppTopLevelItem::Include(inc) = it {
            if !inc.is_conditional {
                if let IncludeResolve::Admitted(sub) =
                    resolve_include_target_raw(root_path, inc, admitted_headers, rejected_headers)
                {
                    if visited.insert(sub.clone()) {
                        if let Some((sk, _)) = extractions.get_key_value(&sub) {
                            expand_header(
                                sk.as_str(),
                                inc.start_byte,
                                extractions,
                                admitted_headers,
                                rejected_headers,
                                &mut visited,
                                &mut out,
                            );
                        }
                    }
                }
            }
        } else {
            let ordinal = out.len();
            out.push(OrderedTuItem {
                file: root_path,
                root_order_byte: item_start_byte(it),
                ordinal,
                item: it,
            });
        }
    }
    out
}

fn collect_tu_ordered_items<'a>(
    root_path: &'a str,
    root_ext: &'a CppFileExtraction,
    ctx: &'a GlobalCppContext<'a>,
) -> Vec<OrderedTuItem<'a>> {
    collect_tu_ordered_items_raw(
        root_path,
        root_ext,
        ctx.extractions,
        &ctx.admitted_headers,
        ctx.rejected_headers,
    )
}

fn item_visible_at(oi: &OrderedTuItem<'_>, at_file: &str, at_byte: usize, at_ordinal: Option<usize>) -> bool {
    if let Some(ord) = at_ordinal {
        if oi.file == at_file {
            return oi.ordinal <= ord && item_start_byte(oi.item) <= at_byte;
        }
        return oi.ordinal <= ord;
    }
    oi.root_order_byte <= at_byte
}

fn scope_has_any_named_entity(
    scope_ns: &[String],
    name: &str,
    at_file: &str,
    at_byte: usize,
    at_ordinal: Option<usize>,
    ordered_items: &[OrderedTuItem<'_>],
) -> bool {
    ordered_items.iter().any(|oi| {
        item_visible_at(oi, at_file, at_byte, at_ordinal)
            && match oi.item {
                CppTopLevelItem::NamespaceDecl {
                    ns_scope,
                    name: n,
                    ..
                } => ns_scope == scope_ns && n == name,
                CppTopLevelItem::NsAlias(na) => {
                    na.enclosing_ns == scope_ns && na.alias_name == name
                }
                CppTopLevelItem::Class(ci) => {
                    ci.owner_class_chain.is_empty() && ci.ns_scope == scope_ns && ci.name == name
                }
                CppTopLevelItem::TypeAlias(ta) => {
                    ta.owner_class_chain.is_empty() && ta.ns_scope == scope_ns && ta.name == name
                }
                CppTopLevelItem::NonFuncDecl(v) => v.ns_scope == scope_ns && v.name == name,
                CppTopLevelItem::UsingDecl(u) => u.enclosing_ns == scope_ns && u.local_name == name,
                CppTopLevelItem::FuncDecl(d) => {
                    !d.is_method && d.ns_scope == scope_ns && d.name == name
                }
                CppTopLevelItem::FuncDef(d) => {
                    !d.is_method && d.ns_scope == scope_ns && d.name == name
                }
                _ => false,
            }
    })
}

enum ClassLookup<'a> {
    Unique(&'a str, &'a CppClassInfo, usize),
    Ambiguous(Vec<String>),
    NotFound,
}

fn resolve_class_in_tu<'a>(
    raw_name: &str,
    enclosing_ns: &[String],
    at_file: &str,
    at_byte: usize,
    at_ordinal: Option<usize>,
    ordered_items: &[OrderedTuItem<'a>],
    ctx: &'a GlobalCppContext<'a>,
) -> ClassLookup<'a> {
    let (is_global, qual_segs, base_name) = parse_qualified_parts(raw_name);
    if base_name.is_empty() {
        return ClassLookup::NotFound;
    }

    let target_ns = if is_global {
        qual_segs
    } else if !qual_segs.is_empty() {
        match resolve_ns_alias(
            &qual_segs,
            enclosing_ns,
            at_file,
            at_byte,
            at_ordinal,
            ordered_items,
        ) {
            NsAliasLookup::Resolved(ns) => ns,
            NsAliasLookup::Blocked => return ClassLookup::NotFound,
            NsAliasLookup::NotAlias => {
                // R02-C: Find winning lexical scope for leading qualifier segment first; never fall through!
                let mut winning_ns = None;
                for depth in (0..=enclosing_ns.len()).rev() {
                    let cand_scope = &enclosing_ns[..depth];
                    if scope_has_any_named_entity(
                        cand_scope,
                        &qual_segs[0],
                        at_file,
                        at_byte,
                        at_ordinal,
                        ordered_items,
                    ) {
                        let mut full = cand_scope.to_vec();
                        full.extend(qual_segs.iter().cloned());
                        winning_ns = Some(full);
                        break;
                    }
                }
                let Some(ns) = winning_ns else {
                    return ClassLookup::NotFound;
                };
                ns
            }
        }
    } else {
        // Unqualified base class name: stop at innermost scope declaring ANY entity named `base_name`!
        let mut winning_ns = None;
        for depth in (0..=enclosing_ns.len()).rev() {
            let cand_scope = &enclosing_ns[..depth];
            if scope_has_any_named_entity(
                cand_scope,
                &base_name,
                at_file,
                at_byte,
                at_ordinal,
                ordered_items,
            ) {
                winning_ns = Some(cand_scope.to_vec());
                break;
            }
        }
        let Some(ns) = winning_ns else {
            return ClassLookup::NotFound;
        };
        ns
    };

    // Check winning scope ONLY: retain forward/template/conditional/error classes & type aliases as blockers!
    let mut body_classes: Vec<(&'a str, &'a CppClassInfo, usize)> = Vec::new();
    let mut has_blocker = false;
    for oi in ordered_items {
        if !item_visible_at(oi, at_file, at_byte, at_ordinal) {
            continue;
        }
        match oi.item {
            CppTopLevelItem::Class(ci)
                if ci.owner_class_chain.is_empty()
                    && ci.ns_scope == target_ns
                    && ci.name == base_name =>
            {
                if ci.has_body && !ci.is_template && !ci.is_conditional && !ci.has_parse_error {
                    body_classes.push((oi.file, ci, oi.ordinal));
                } else if !ci.has_body && !ci.is_template && !ci.is_conditional && !ci.has_parse_error
                {
                    // Clean forward declaration does not block a later clean body definition in the same scope,
                    // but if no body definition exists, body_classes stays empty -> NotFound.
                } else {
                    has_blocker = true;
                }
            }
            CppTopLevelItem::TypeAlias(ta)
                if ta.owner_class_chain.is_empty()
                    && ta.ns_scope == target_ns
                    && ta.name == base_name =>
            {
                has_blocker = true;
            }
            CppTopLevelItem::NonFuncDecl(v) if v.ns_scope == target_ns && v.name == base_name => {
                has_blocker = true;
            }
            CppTopLevelItem::UsingDecl(ud)
                if ud.enclosing_ns == target_ns && ud.local_name == base_name =>
            {
                has_blocker = true;
            }
            _ => {}
        }
    }
    let _ = ctx;
    if has_blocker {
        return ClassLookup::NotFound;
    }
    if body_classes.len() == 1 {
        return ClassLookup::Unique(body_classes[0].0, body_classes[0].1, body_classes[0].2);
    }
    if body_classes.len() > 1 {
        let mut cands: Vec<String> = body_classes
            .iter()
            .map(|(_, c, _)| c.canonical_key.clone())
            .collect();
        cands.sort();
        cands.dedup();
        if cands.len() == 1 {
            return ClassLookup::Unique(body_classes[0].0, body_classes[0].1, body_classes[0].2);
        }
        return ClassLookup::Ambiguous(cands);
    }
    ClassLookup::NotFound
}

enum NsAliasLookup {
    Resolved(Vec<String>),
    NotAlias,
    Blocked,
}

fn item_strictly_before_ordinal(
    oi: &OrderedTuItem<'_>,
    decl_file: &str,
    decl_byte: usize,
    decl_ordinal: usize,
) -> bool {
    if oi.ordinal >= decl_ordinal {
        return false;
    }
    if oi.file == decl_file {
        return item_start_byte(oi.item) < decl_byte;
    }
    true
}

fn scope_has_entity_before(
    scope_ns: &[String],
    name: &str,
    decl_file: &str,
    decl_byte: usize,
    decl_ordinal: usize,
    ordered_items: &[OrderedTuItem<'_>],
) -> bool {
    ordered_items.iter().any(|oi| {
        item_strictly_before_ordinal(oi, decl_file, decl_byte, decl_ordinal)
            && match oi.item {
                CppTopLevelItem::NamespaceDecl {
                    ns_scope,
                    name: n,
                    ..
                } => ns_scope == scope_ns && n == name,
                CppTopLevelItem::NsAlias(na) => {
                    na.enclosing_ns == scope_ns && na.alias_name == name
                }
                CppTopLevelItem::Class(ci) => {
                    ci.owner_class_chain.is_empty() && ci.ns_scope == scope_ns && ci.name == name
                }
                CppTopLevelItem::TypeAlias(ta) => {
                    ta.owner_class_chain.is_empty() && ta.ns_scope == scope_ns && ta.name == name
                }
                CppTopLevelItem::NonFuncDecl(v) => v.ns_scope == scope_ns && v.name == name,
                CppTopLevelItem::UsingDecl(u) => u.enclosing_ns == scope_ns && u.local_name == name,
                CppTopLevelItem::FuncDecl(d) => {
                    !d.is_method && d.ns_scope == scope_ns && d.name == name
                }
                CppTopLevelItem::FuncDef(d) => {
                    !d.is_method && d.ns_scope == scope_ns && d.name == name
                }
                _ => false,
            }
    })
}

fn scope_is_proven_namespace_before(
    scope_ns: &[String],
    name: &str,
    decl_file: &str,
    decl_byte: usize,
    decl_ordinal: usize,
    ordered_items: &[OrderedTuItem<'_>],
) -> bool {
    let mut has_ns = false;
    for oi in ordered_items {
        if !item_strictly_before_ordinal(oi, decl_file, decl_byte, decl_ordinal) {
            continue;
        }
        match oi.item {
            CppTopLevelItem::NamespaceDecl {
                ns_scope,
                name: n,
                is_conditional,
                ..
            } if ns_scope == scope_ns && n == name => {
                if *is_conditional {
                    return false;
                }
                has_ns = true;
            }
            CppTopLevelItem::NsAlias(na)
                if na.enclosing_ns == scope_ns && na.alias_name == name =>
            {
                return false;
            }
            CppTopLevelItem::Class(ci)
                if ci.owner_class_chain.is_empty() && ci.ns_scope == scope_ns && ci.name == name =>
            {
                return false;
            }
            CppTopLevelItem::TypeAlias(ta)
                if ta.owner_class_chain.is_empty() && ta.ns_scope == scope_ns && ta.name == name =>
            {
                return false;
            }
            CppTopLevelItem::NonFuncDecl(v) if v.ns_scope == scope_ns && v.name == name => {
                return false;
            }
            CppTopLevelItem::UsingDecl(u) if u.enclosing_ns == scope_ns && u.local_name == name => {
                return false;
            }
            CppTopLevelItem::FuncDecl(d)
                if !d.is_method && d.ns_scope == scope_ns && d.name == name =>
            {
                return false;
            }
            CppTopLevelItem::FuncDef(d)
                if !d.is_method && d.ns_scope == scope_ns && d.name == name =>
            {
                return false;
            }
            _ => {}
        }
    }
    has_ns
}

fn resolve_namespace_path_at_decl(
    target_raw: &str,
    enclosing_ns: &[String],
    decl_file: &str,
    decl_byte: usize,
    decl_ordinal: usize,
    ordered_items: &[OrderedTuItem<'_>],
) -> Option<Vec<String>> {
    let (t_glob, t_segs, t_last) = parse_qualified_parts(target_raw);
    let mut parts = t_segs;
    if !t_last.is_empty() {
        parts.push(t_last);
    }
    if parts.is_empty() {
        return None;
    }
    let prefix = if t_glob {
        Vec::new()
    } else {
        let mut win = None;
        for depth in (0..=enclosing_ns.len()).rev() {
            let cand = &enclosing_ns[..depth];
            if scope_has_entity_before(
                cand,
                &parts[0],
                decl_file,
                decl_byte,
                decl_ordinal,
                ordered_items,
            ) {
                win = Some(cand.to_vec());
                break;
            }
        }
        win?
    };
    let mut cur = prefix;
    for seg in parts {
        if !scope_is_proven_namespace_before(
            &cur,
            &seg,
            decl_file,
            decl_byte,
            decl_ordinal,
            ordered_items,
        ) {
            return None;
        }
        cur.push(seg);
    }
    Some(cur)
}

fn resolve_using_decl_target_ns(
    ud_oi: &OrderedTuItem<'_>,
    ud: &CppUsingDeclInfo,
    ordered_items: &[OrderedTuItem<'_>],
) -> Option<(Vec<String>, String)> {
    if ud.is_conditional {
        return None;
    }
    let (glob, segs, name) = parse_qualified_parts(&ud.target_qualified);
    if segs.is_empty() || name.is_empty() {
        return None;
    }
    let target_ns = if glob {
        resolve_namespace_path_at_decl(
            &format!("::{}", segs.join("::")),
            &ud.enclosing_ns,
            ud_oi.file,
            ud.start_byte,
            ud_oi.ordinal,
            ordered_items,
        )?
    } else {
        let mut via_alias = None;
        if let Some(prev_ord) = ud_oi.ordinal.checked_sub(1) {
            match resolve_ns_alias(
                &segs,
                &ud.enclosing_ns,
                ud_oi.file,
                ud.start_byte,
                Some(prev_ord),
                ordered_items,
            ) {
                NsAliasLookup::Resolved(r) => via_alias = Some(r),
                NsAliasLookup::Blocked => return None,
                NsAliasLookup::NotAlias => {}
            }
        }
        if let Some(r) = via_alias {
            // Confirm remaining nested namespace segments (if any) are proven namespaces at decl time
            let base_len = r.len().saturating_sub(segs.len().saturating_sub(1));
            let mut cur = r[..base_len].to_vec();
            for seg in &r[base_len..] {
                if !scope_is_proven_namespace_before(
                    &cur,
                    seg,
                    ud_oi.file,
                    ud.start_byte,
                    ud_oi.ordinal,
                    ordered_items,
                ) {
                    return None;
                }
                cur.push(seg.clone());
            }
            cur
        } else {
            resolve_namespace_path_at_decl(
                &segs.join("::"),
                &ud.enclosing_ns,
                ud_oi.file,
                ud.start_byte,
                ud_oi.ordinal,
                ordered_items,
            )?
        }
    };
    Some((target_ns, name))
}

fn resolve_ns_alias<'a>(
    segs: &[String],
    enclosing_ns: &[String],
    at_file: &str,
    at_byte: usize,
    at_ordinal: Option<usize>,
    ordered_items: &[OrderedTuItem<'a>],
) -> NsAliasLookup {
    if segs.is_empty() {
        return NsAliasLookup::NotAlias;
    }
    // R02-B: Innermost lexical scope wins! Stop at first enclosing scope declaring `segs[0]`.
    for depth in (0..=enclosing_ns.len()).rev() {
        let cand_scope = &enclosing_ns[..depth];
        if !scope_has_any_named_entity(
            cand_scope,
            &segs[0],
            at_file,
            at_byte,
            at_ordinal,
            ordered_items,
        ) {
            continue;
        }
        let mut aliases: Vec<(&OrderedTuItem<'a>, &'a CppNsAliasInfo)> = Vec::new();
        let mut has_non_alias = false;
        for oi in ordered_items {
            if !item_visible_at(oi, at_file, at_byte, at_ordinal) {
                continue;
            }
            match oi.item {
                CppTopLevelItem::NsAlias(na)
                    if na.enclosing_ns == cand_scope && na.alias_name == segs[0] =>
                {
                    aliases.push((oi, na));
                }
                CppTopLevelItem::NamespaceDecl { ns_scope, name, .. }
                    if ns_scope == cand_scope && name == &segs[0] =>
                {
                    has_non_alias = true;
                }
                CppTopLevelItem::Class(ci)
                    if ci.owner_class_chain.is_empty()
                        && ci.ns_scope == cand_scope
                        && ci.name == segs[0] =>
                {
                    has_non_alias = true;
                }
                CppTopLevelItem::TypeAlias(ta)
                    if ta.owner_class_chain.is_empty()
                        && ta.ns_scope == cand_scope
                        && ta.name == segs[0] =>
                {
                    has_non_alias = true;
                }
                CppTopLevelItem::NonFuncDecl(v)
                    if v.ns_scope == cand_scope && v.name == segs[0] =>
                {
                    has_non_alias = true;
                }
                CppTopLevelItem::UsingDecl(u)
                    if u.enclosing_ns == cand_scope && u.local_name == segs[0] =>
                {
                    has_non_alias = true;
                }
                _ => {}
            }
        }
        if aliases.is_empty() {
            return NsAliasLookup::NotAlias;
        }
        if has_non_alias || aliases.iter().any(|(_, a)| a.is_conditional) {
            return NsAliasLookup::Blocked;
        }
        // R02-R1: Resolve EACH alias target at its OWN declaration site and require resolved-target agreement!
        let mut resolved_base_opt: Option<Vec<String>> = None;
        for (alias_oi, alias_na) in &aliases {
            let Some(res_target) = resolve_namespace_path_at_decl(
                &alias_na.target_ns,
                cand_scope,
                alias_oi.file,
                alias_na.start_byte,
                alias_oi.ordinal,
                ordered_items,
            ) else {
                return NsAliasLookup::Blocked;
            };
            if let Some(ref prev) = resolved_base_opt {
                if prev != &res_target {
                    return NsAliasLookup::Blocked;
                }
            } else {
                resolved_base_opt = Some(res_target);
            }
        }
        let mut resolved = resolved_base_opt.unwrap();
        resolved.extend(segs[1..].iter().cloned());
        return NsAliasLookup::Resolved(resolved);
    }
    NsAliasLookup::NotAlias
}

fn namespace_has_using_directive_or_inline_before<'a>(
    target_ns: &[String],
    decl_file: &str,
    decl_byte: usize,
    decl_ordinal: usize,
    ordered_items: &[OrderedTuItem<'a>],
) -> bool {
    for oi in ordered_items {
        if !item_strictly_before_ordinal(oi, decl_file, decl_byte, decl_ordinal) {
            continue;
        }
        match oi.item {
            CppTopLevelItem::UsingDirective(ud) if ud.enclosing_ns == target_ns => return true,
            CppTopLevelItem::InlineNamespace { ns_scope, .. }
                if ns_scope.len() > target_ns.len() && ns_scope.starts_with(target_ns) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn namespace_has_using_directive_or_inline<'a>(
    target_ns: &[String],
    at_byte: usize,
    ordered_items: &[OrderedTuItem<'a>],
) -> bool {
    for oi in ordered_items {
        if oi.root_order_byte > at_byte {
            continue;
        }
        match oi.item {
            CppTopLevelItem::UsingDirective(ud) if ud.enclosing_ns == target_ns => return true,
            CppTopLevelItem::InlineNamespace { ns_scope, .. }
                if ns_scope.len() > target_ns.len() && ns_scope.starts_with(target_ns) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn resolve_call_site(
    rel_path: &str,
    ext: &CppFileExtraction,
    call: &CppCallSite,
    tu: &TuClosure,
    ordered_items: &[OrderedTuItem<'_>],
    ctx: &GlobalCppContext<'_>,
    res: &mut CompactCppResolution,
    is_complete: &mut bool,
) -> Result<(), ResourceBudgetError> {
    let caller_ck = call
        .enclosing_func_ck
        .clone()
        .unwrap_or_else(|| cpp_module_canonical_key(rel_path));

    let push_unres = |res: &mut CompactCppResolution,
                      is_complete: &mut bool,
                      reason: UnresolvedRefReason| {
        *is_complete = false;
        res.unresolved.try_push(UnresolvedReference {
            file: rel_path.to_string(),
            enclosing_symbol: call.enclosing_func_ck.clone(),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_callee.clone(),
            reason,
        })
    };

    if call.has_parse_error || call.enclosing_has_parse_error || ext.has_parse_errors {
        push_unres(res, is_complete, UnresolvedRefReason::ParseErrorInSite)?;
        return Ok(());
    }

    if call.in_conditional
        || call.enclosing_is_conditional
        || ext.has_unsupported_preproc
        || tu.tainted_tous_wide
        || tu
            .earliest_unavailable_byte
            .is_some_and(|eb| eb <= call.start_byte)
    {
        push_unres(res, is_complete, UnresolvedRefReason::MacroOrCfgUnsupported)?;
        return Ok(());
    }

    if check_guard_collision(call, tu, ctx) {
        push_unres(res, is_complete, UnresolvedRefReason::MacroOrCfgUnsupported)?;
        return Ok(());
    }

    if call.shadowed_by_local || call.shadowed_by_param || call.shadowed_as_non_func_local {
        push_unres(res, is_complete, UnresolvedRefReason::DynamicCallee)?;
        return Ok(());
    }

    match call.kind {
        CppCallKind::UnsupportedCallee => {
            push_unres(res, is_complete, UnresolvedRefReason::DynamicCallee)?;
        }
        CppCallKind::FieldMember => {
            // CPP-3b concrete object receivers & ptr->m() / ref.m() are explicitly deferred
            push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
        }
        CppCallKind::ThisArrowMember => {
            if effective_enclosing_static_status(ext, call, ordered_items)
                != EnclosingStaticStatus::NonStatic
            {
                push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
                return Ok(());
            }
            let Some(ref mname) = call.callee_name else {
                push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
                return Ok(());
            };
            resolve_same_class_member_call(
                rel_path,
                &caller_ck,
                call,
                mname,
                ordered_items,
                ctx,
                res,
                is_complete,
            )?;
        }
        CppCallKind::UnqualifiedIdent => {
            let Some(ref cname) = call.callee_name else {
                push_unres(res, is_complete, UnresolvedRefReason::DynamicCallee)?;
                return Ok(());
            };
            // CPP-R02-R2: Both static and non-static member bodies retain class-scope lookup first.
            if !call.enclosing_class_chain.is_empty() {
                match lookup_in_class_hierarchy(call, cname, ordered_items, ctx) {
                    ClassScopeLookup::ProvablyAbsent => {}
                    ClassScopeLookup::Blocked(reason) => {
                        push_unres(res, is_complete, reason)?;
                        return Ok(());
                    }
                    ClassScopeLookup::FoundInClass => {
                        match effective_enclosing_static_status(ext, call, ordered_items) {
                            EnclosingStaticStatus::Static => {
                                resolve_unqualified_static_member_call(
                                    rel_path,
                                    &caller_ck,
                                    call,
                                    cname,
                                    ordered_items,
                                    ctx,
                                    res,
                                    is_complete,
                                )?;
                            }
                            EnclosingStaticStatus::NonStatic => {
                                resolve_same_class_member_call(
                                    rel_path,
                                    &caller_ck,
                                    call,
                                    cname,
                                    ordered_items,
                                    ctx,
                                    res,
                                    is_complete,
                                )?;
                            }
                            EnclosingStaticStatus::Indeterminate => {
                                push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
                            }
                        }
                        return Ok(());
                    }
                }
            }

            // ADL-free restriction (CPP-C23): unqualified call with non-scalar arg may invoke ADL -> block!
            if !args_are_adl_free(&call.args) {
                push_unres(res, is_complete, UnresolvedRefReason::UnboundName)?;
                return Ok(());
            }

            // Check `using namespace ...;` taint in enclosing scopes
            for oi in ordered_items {
                if oi.root_order_byte <= call.start_byte {
                    if let CppTopLevelItem::UsingDirective(ud) = oi.item {
                        if call.enclosing_ns.starts_with(&ud.enclosing_ns) {
                            push_unres(res, is_complete, UnresolvedRefReason::MacroOrCfgUnsupported)?;
                            return Ok(());
                        }
                    }
                }
            }

            // Walk enclosing namespace scopes innermost-first, integrating explicit `using ns::f;`
            // so outer `using` never overrides a nearer winning declaration!
            for depth in (0..=call.enclosing_ns.len()).rev() {
                let ns = call.enclosing_ns[..depth].to_vec();
                let has_non_func = ordered_items.iter().any(|oi| {
                    oi.root_order_byte <= call.start_byte
                        && matches!(oi.item, CppTopLevelItem::NonFuncDecl(v) if v.ns_scope == ns && v.name == *cname)
                });
                let has_local_funcs = ordered_items.iter().any(|oi| {
                    oi.root_order_byte <= call.start_byte
                        && match oi.item {
                            CppTopLevelItem::FuncDecl(d) => {
                                !d.is_method
                                    && ns_visible_match(oi.file, &d.ns_scope, rel_path, &ns)
                                    && d.name == *cname
                            }
                            CppTopLevelItem::FuncDef(d) => {
                                !d.is_method
                                    && ns_visible_match(oi.file, &d.ns_scope, rel_path, &ns)
                                    && d.name == *cname
                            }
                            _ => false,
                        }
                });
                let local_usings: Vec<(&OrderedTuItem<'_>, &CppUsingDeclInfo)> = ordered_items
                    .iter()
                    .filter(|oi| oi.root_order_byte <= call.start_byte)
                    .filter_map(|oi| match oi.item {
                        CppTopLevelItem::UsingDecl(ud)
                            if ud.enclosing_ns == ns && ud.local_name == *cname =>
                        {
                            Some((oi, ud))
                        }
                        _ => None,
                    })
                    .collect();

                let has_type_or_ns_blocker = ordered_items.iter().any(|oi| {
                    oi.root_order_byte <= call.start_byte
                        && match oi.item {
                            CppTopLevelItem::Class(ci) => {
                                ci.owner_class_chain.is_empty()
                                    && ci.ns_scope == ns
                                    && ci.name == *cname
                            }
                            CppTopLevelItem::TypeAlias(ta) => {
                                ta.owner_class_chain.is_empty()
                                    && ta.ns_scope == ns
                                    && ta.name == *cname
                            }
                            CppTopLevelItem::NamespaceDecl {
                                ns_scope,
                                name: n,
                                ..
                            } => *ns_scope == ns && n == cname,
                            CppTopLevelItem::NsAlias(na) => {
                                na.enclosing_ns == ns && na.alias_name == *cname
                            }
                            _ => false,
                        }
                });

                if !has_non_func
                    && !has_local_funcs
                    && local_usings.is_empty()
                    && !has_type_or_ns_blocker
                {
                    continue;
                }
                if has_non_func
                    || (!has_local_funcs && local_usings.is_empty() && has_type_or_ns_blocker)
                {
                    push_unres(res, is_complete, UnresolvedRefReason::DynamicCallee)?;
                    return Ok(());
                }
                if !local_usings.is_empty() {
                    if has_local_funcs || local_usings.len() > 1 {
                        let mut cands: Vec<String> = local_usings
                            .iter()
                            .map(|(_, u)| u.target_qualified.clone())
                            .collect();
                        if has_local_funcs {
                            cands.push(cname.clone());
                        }
                        push_unres(
                            res,
                            is_complete,
                            UnresolvedRefReason::AmbiguousTarget { candidates: cands },
                        )?;
                        return Ok(());
                    }
                    let (ud_oi, ud) = local_usings[0];
                    resolve_free_call_via_using_decl(
                        rel_path,
                        &caller_ck,
                        call,
                        ud_oi,
                        ud,
                        EdgeProvenanceKind::ImportedDirectCall,
                        ordered_items,
                        ctx,
                        res,
                        is_complete,
                    )?;
                    return Ok(());
                }

                let prov = if ordered_items.iter().any(|oi| {
                    oi.file == rel_path
                        && oi.root_order_byte <= call.start_byte
                        && matches!(
                            oi.item,
                            CppTopLevelItem::FuncDef(d)
                                if !d.is_method
                                    && ns_visible_match(oi.file, &d.ns_scope, rel_path, &ns)
                                    && d.name == *cname
                        )
                }) {
                    EdgeProvenanceKind::LexicalDirectCall
                } else {
                    EdgeProvenanceKind::ImportedDirectCall
                };
                resolve_free_call_in_ns(
                    rel_path,
                    &caller_ck,
                    call,
                    &ns,
                    cname,
                    prov,
                    ordered_items,
                    ctx,
                    res,
                    is_complete,
                )?;
                return Ok(());
            }

            res.waiters.record(&["sym:", &cname])?;
            push_unres(res, is_complete, UnresolvedRefReason::UnboundName)?;
        }
        CppCallKind::QualifiedIdent => {
            let Some(ref cname) = call.callee_name else {
                push_unres(res, is_complete, UnresolvedRefReason::DynamicCallee)?;
                return Ok(());
            };
            let resolved_segs = if call.is_global_qualified {
                call.scope_segments.clone()
            } else {
                match resolve_ns_alias(
                    &call.scope_segments,
                    &call.enclosing_ns,
                    rel_path,
                    call.start_byte,
                    None,
                    ordered_items,
                ) {
                    NsAliasLookup::Resolved(r) => r,
                    NsAliasLookup::Blocked => {
                        push_unres(res, is_complete, UnresolvedRefReason::MacroOrCfgUnsupported)?;
                        return Ok(());
                    }
                    NsAliasLookup::NotAlias => {
                        // R02-C: Determine winning lexical scope for leading scope segment FIRST;
                        // never fall through to outer scopes past a nearer declaration!
                        if let Some(first_seg) = call.scope_segments.first() {
                            let mut win_prefix = None;
                            for depth in (0..=call.enclosing_ns.len()).rev() {
                                let cand_scope = &call.enclosing_ns[..depth];
                                if scope_has_any_named_entity(
                                    cand_scope,
                                    first_seg,
                                    rel_path,
                                    call.start_byte,
                                    None,
                                    ordered_items,
                                ) {
                                    let mut full = cand_scope.to_vec();
                                    full.extend(call.scope_segments.iter().cloned());
                                    win_prefix = Some(full);
                                    break;
                                }
                            }
                            let Some(ws) = win_prefix else {
                                push_unres(res, is_complete, UnresolvedRefReason::UnboundName)?;
                                return Ok(());
                            };
                            ws
                        } else {
                            call.scope_segments.clone()
                        }
                    }
                }
            };

            // Check if qualified target is a static member call `Ns::Cls::fn(...)` (CPP-2)
            if let Some(cls_name) = resolved_segs.last() {
                let ns_part = resolved_segs[..resolved_segs.len() - 1].to_vec();
                let cls_cands: Vec<(&str, &CppClassInfo)> = ordered_items
                    .iter()
                    .filter(|oi| oi.root_order_byte <= call.start_byte)
                    .filter_map(|oi| match oi.item {
                        CppTopLevelItem::Class(ci)
                            if ci.owner_class_chain.is_empty()
                                && ci.ns_scope == ns_part
                                && ci.name == *cls_name =>
                        {
                            Some((oi.file, ci))
                        }
                        _ => None,
                    })
                    .collect();
                let has_non_class_blocker = ordered_items.iter().any(|oi| {
                    oi.root_order_byte <= call.start_byte
                        && match oi.item {
                            CppTopLevelItem::TypeAlias(ta) => {
                                ta.owner_class_chain.is_empty()
                                    && ta.ns_scope == ns_part
                                    && ta.name == *cls_name
                            }
                            CppTopLevelItem::NonFuncDecl(v) => {
                                v.ns_scope == ns_part && v.name == *cls_name
                            }
                            CppTopLevelItem::UsingDecl(ud) => {
                                ud.enclosing_ns == ns_part && ud.local_name == *cls_name
                            }
                            _ => false,
                        }
                });
                if !cls_cands.is_empty() {
                    let body_cands: Vec<(&str, &CppClassInfo)> = cls_cands
                        .iter()
                        .copied()
                        .filter(|(_, c)| {
                            c.has_body && !c.is_template && !c.is_conditional && !c.has_parse_error
                        })
                        .collect();
                    let has_bad_cand = cls_cands
                        .iter()
                        .any(|(_, c)| c.is_template || c.is_conditional || c.has_parse_error);
                    if has_non_class_blocker || has_bad_cand || body_cands.is_empty() {
                        push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
                        return Ok(());
                    }
                    let mut cks: Vec<&str> = body_cands.iter().map(|(_, c)| c.canonical_key.as_str()).collect();
                    cks.sort_unstable();
                    cks.dedup();
                    if cks.len() > 1 {
                        push_unres(
                            res,
                            is_complete,
                            UnresolvedRefReason::AmbiguousTarget {
                                candidates: cks.into_iter().map(ToString::to_string).collect(),
                            },
                        )?;
                        return Ok(());
                    }
                    let (cls_file, ci) = body_cands[0];
                    resolve_static_member_call(
                        rel_path,
                        &caller_ck,
                        call,
                        cls_file,
                        ci,
                        cname,
                        ordered_items,
                        ctx,
                        res,
                        is_complete,
                    )?;
                    return Ok(());
                }
                if has_non_class_blocker {
                    push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
                    return Ok(());
                }
            }

            // Otherwise qualified namespace free call `ns::f(...)` (CPP-1)
            let target_ns = resolved_segs;
            for depth in 0..=target_ns.len() {
                if namespace_has_using_directive_or_inline(
                    &target_ns[..depth],
                    call.start_byte,
                    ordered_items,
                ) {
                    push_unres(res, is_complete, UnresolvedRefReason::MacroOrCfgUnsupported)?;
                    return Ok(());
                }
            }

            let has_non_func = ordered_items.iter().any(|oi| {
                oi.root_order_byte <= call.start_byte
                    && matches!(oi.item, CppTopLevelItem::NonFuncDecl(v) if v.ns_scope == target_ns && v.name == *cname)
            });
            if has_non_func {
                push_unres(res, is_complete, UnresolvedRefReason::DynamicCallee)?;
                return Ok(());
            }
            let ns_usings: Vec<(&OrderedTuItem<'_>, &CppUsingDeclInfo)> = ordered_items
                .iter()
                .filter(|oi| oi.root_order_byte <= call.start_byte)
                .filter_map(|oi| match oi.item {
                    CppTopLevelItem::UsingDecl(ud)
                        if ud.enclosing_ns == target_ns && ud.local_name == *cname =>
                    {
                        Some((oi, ud))
                    }
                    _ => None,
                })
                .collect();
            let has_local_funcs = ordered_items.iter().any(|oi| {
                oi.root_order_byte <= call.start_byte
                    && match oi.item {
                        CppTopLevelItem::FuncDecl(d) => {
                            !d.is_method
                                && ns_visible_match(oi.file, &d.ns_scope, rel_path, &target_ns)
                                && d.name == *cname
                        }
                        CppTopLevelItem::FuncDef(d) => {
                            !d.is_method
                                && ns_visible_match(oi.file, &d.ns_scope, rel_path, &target_ns)
                                && d.name == *cname
                        }
                        _ => false,
                    }
            });
            if !ns_usings.is_empty() {
                if has_local_funcs || ns_usings.len() > 1 {
                    let mut cands: Vec<String> = ns_usings
                        .iter()
                        .map(|(_, u)| u.target_qualified.clone())
                        .collect();
                    if has_local_funcs {
                        cands.push(cname.clone());
                    }
                    push_unres(
                        res,
                        is_complete,
                        UnresolvedRefReason::AmbiguousTarget { candidates: cands },
                    )?;
                    return Ok(());
                }
                let (ud_oi, ud) = ns_usings[0];
                resolve_free_call_via_using_decl(
                    rel_path,
                    &caller_ck,
                    call,
                    ud_oi,
                    ud,
                    EdgeProvenanceKind::ModuleQualifiedCall,
                    ordered_items,
                    ctx,
                    res,
                    is_complete,
                )?;
                return Ok(());
            }
            let has_type_or_ns_blocker = ordered_items.iter().any(|oi| {
                oi.root_order_byte <= call.start_byte
                    && match oi.item {
                        CppTopLevelItem::Class(ci) => {
                            ci.owner_class_chain.is_empty()
                                && ci.ns_scope == target_ns
                                && ci.name == *cname
                        }
                        CppTopLevelItem::TypeAlias(ta) => {
                            ta.owner_class_chain.is_empty()
                                && ta.ns_scope == target_ns
                                && ta.name == *cname
                        }
                        CppTopLevelItem::NamespaceDecl {
                            ns_scope,
                            name: n,
                            ..
                        } => *ns_scope == target_ns && n == cname,
                        CppTopLevelItem::NsAlias(na) => {
                            na.enclosing_ns == target_ns && na.alias_name == *cname
                        }
                        _ => false,
                    }
            });
            if !has_local_funcs && ns_usings.is_empty() && has_type_or_ns_blocker {
                push_unres(res, is_complete, UnresolvedRefReason::DynamicCallee)?;
                return Ok(());
            }

            resolve_free_call_in_ns(
                rel_path,
                &caller_ck,
                call,
                &target_ns,
                cname,
                EdgeProvenanceKind::ModuleQualifiedCall,
                ordered_items,
                ctx,
                res,
                is_complete,
            )?;
        }
    }
    Ok(())
}

fn ns_visible_match(
    item_file: &str,
    item_ns: &[String],
    call_file: &str,
    target_ns: &[String],
) -> bool {
    if item_ns == target_ns {
        return true;
    }
    item_file == call_file
        && item_ns.len() > target_ns.len()
        && item_ns.starts_with(target_ns)
        && item_ns[target_ns.len()..].iter().all(|s| s.starts_with("<anon"))
}

#[allow(clippy::too_many_arguments)]
fn resolve_free_call_via_using_decl(
    rel_path: &str,
    caller_ck: &str,
    call: &CppCallSite,
    ud_oi: &OrderedTuItem<'_>,
    ud: &CppUsingDeclInfo,
    prov: EdgeProvenanceKind,
    ordered_items: &[OrderedTuItem<'_>],
    ctx: &GlobalCppContext<'_>,
    res: &mut CompactCppResolution,
    is_complete: &mut bool,
) -> Result<(), ResourceBudgetError> {
    let Some((target_ns, target_name)) = resolve_using_decl_target_ns(ud_oi, ud, ordered_items)
    else {
        *is_complete = false;
        res.unresolved.try_push(UnresolvedReference {
            file: rel_path.to_string(),
            enclosing_symbol: call.enclosing_func_ck.clone(),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_callee.clone(),
            reason: UnresolvedRefReason::MacroOrCfgUnsupported,
        })?;
        return Ok(());
    };
    for depth in 0..=target_ns.len() {
        if namespace_has_using_directive_or_inline_before(
            &target_ns[..depth],
            ud_oi.file,
            ud.start_byte,
            ud_oi.ordinal,
            ordered_items,
        ) {
            *is_complete = false;
            res.unresolved.try_push(UnresolvedReference {
                file: rel_path.to_string(),
                enclosing_symbol: call.enclosing_func_ck.clone(),
                line: call.line,
                kind: UnresolvedRefKind::Call,
                raw_target: call.raw_callee.clone(),
                reason: UnresolvedRefReason::MacroOrCfgUnsupported,
            })?;
            return Ok(());
        }
    }
    let has_blocker_in_target = ordered_items.iter().any(|oi| {
        item_strictly_before_ordinal(oi, ud_oi.file, ud.start_byte, ud_oi.ordinal)
            && match oi.item {
                CppTopLevelItem::NonFuncDecl(v) => {
                    v.ns_scope == target_ns && v.name == target_name
                }
                CppTopLevelItem::UsingDecl(u) => {
                    u.enclosing_ns == target_ns && u.local_name == target_name
                }
                _ => false,
            }
    });
    if has_blocker_in_target {
        *is_complete = false;
        res.unresolved.try_push(UnresolvedReference {
            file: rel_path.to_string(),
            enclosing_symbol: call.enclosing_func_ck.clone(),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_callee.clone(),
            reason: UnresolvedRefReason::DynamicCallee,
        })?;
        return Ok(());
    }
    let mut cands: Vec<CandItem<'_>> = Vec::new();
    for oi in ordered_items {
        if !item_strictly_before_ordinal(oi, ud_oi.file, ud.start_byte, ud_oi.ordinal) {
            continue;
        }
        match oi.item {
            CppTopLevelItem::FuncDecl(d)
                if !d.is_method
                    && ns_visible_match(oi.file, &d.ns_scope, ud_oi.file, &target_ns)
                    && d.name == target_name =>
            {
                cands.push(CandItem::Decl(oi.file, d));
            }
            CppTopLevelItem::FuncDef(d)
                if !d.is_method
                    && ns_visible_match(oi.file, &d.ns_scope, ud_oi.file, &target_ns)
                    && d.name == target_name =>
            {
                cands.push(CandItem::Def(oi.file, d));
            }
            _ => {}
        }
    }
    resolve_free_call_with_cands(
        rel_path,
        caller_ck,
        call,
        &target_ns,
        &target_name,
        prov,
        cands,
        ordered_items,
        ctx,
        res,
        is_complete,
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn resolve_free_call_in_ns(
    rel_path: &str,
    caller_ck: &str,
    call: &CppCallSite,
    target_ns: &[String],
    cname: &str,
    prov: EdgeProvenanceKind,
    ordered_items: &[OrderedTuItem<'_>],
    ctx: &GlobalCppContext<'_>,
    res: &mut CompactCppResolution,
    is_complete: &mut bool,
) -> Result<(), ResourceBudgetError> {
    let mut cands: Vec<CandItem<'_>> = Vec::new();
    for oi in ordered_items {
        if oi.root_order_byte > call.start_byte {
            continue;
        }
        match oi.item {
            CppTopLevelItem::FuncDecl(d)
                if !d.is_method
                    && ns_visible_match(oi.file, &d.ns_scope, rel_path, target_ns)
                    && d.name == cname =>
            {
                cands.push(CandItem::Decl(oi.file, d));
            }
            CppTopLevelItem::FuncDef(d)
                if !d.is_method
                    && ns_visible_match(oi.file, &d.ns_scope, rel_path, target_ns)
                    && d.name == cname =>
            {
                cands.push(CandItem::Def(oi.file, d));
            }
            _ => {}
        }
    }
    resolve_free_call_with_cands(
        rel_path,
        caller_ck,
        call,
        target_ns,
        cname,
        prov,
        cands,
        ordered_items,
        ctx,
        res,
        is_complete,
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn resolve_free_call_with_cands(
    rel_path: &str,
    caller_ck: &str,
    call: &CppCallSite,
    target_ns: &[String],
    cname: &str,
    prov: EdgeProvenanceKind,
    cands: Vec<CandItem<'_>>,
    ordered_items: &[OrderedTuItem<'_>],
    ctx: &GlobalCppContext<'_>,
    res: &mut CompactCppResolution,
    is_complete: &mut bool,
) -> Result<(), ResourceBudgetError> {

    if cands.is_empty() {
        res.waiters.record(&["sym:", &cname])?;
        *is_complete = false;
        res.unresolved.try_push(UnresolvedReference {
            file: rel_path.to_string(),
            enclosing_symbol: call.enclosing_func_ck.clone(),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_callee.clone(),
            reason: UnresolvedRefReason::UnboundName,
        })?;
        return Ok(());
    }

    // O2 overload / template / deleted / defaulted competition across >= 2 candidates -> AmbiguousTarget
    if cands.len() >= 2
        && cands.iter().any(|c| match c {
            CandItem::Decl(_, d) => {
                d.is_template || d.is_deleted || d.is_defaulted || d.is_pure_virtual
            }
            CandItem::Def(_, d) => d.is_template || d.is_duplicate_in_file,
        })
    {
        *is_complete = false;
        res.unresolved.try_push(UnresolvedReference {
            file: rel_path.to_string(),
            enclosing_symbol: call.enclosing_func_ck.clone(),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_callee.clone(),
            reason: UnresolvedRefReason::AmbiguousTarget {
                candidates: vec![cname.to_string()],
            },
        })?;
        return Ok(());
    }

    // Any unsupported / template / conditional / error / deleted / extern_c conflict blocks!
    if cands.iter().any(CandItem::is_blocked_spec) {
        *is_complete = false;
        res.unresolved.try_push(UnresolvedReference {
            file: rel_path.to_string(),
            enclosing_symbol: call.enclosing_func_ck.clone(),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_callee.clone(),
            reason: UnresolvedRefReason::MacroOrCfgUnsupported,
        })?;
        return Ok(());
    }

    // Check `extern "C"` consistency among visible declarations/definitions
    let any_ext_c = cands.iter().any(|c| match c {
        CandItem::Decl(_, d) => d.is_extern_c,
        CandItem::Def(_, d) => d.is_extern_c,
    });
    let all_ext_c = cands.iter().all(|c| match c {
        CandItem::Decl(_, d) => d.is_extern_c,
        CandItem::Def(_, d) => d.is_extern_c,
    });
    if any_ext_c && !all_ext_c {
        *is_complete = false;
        res.unresolved.try_push(UnresolvedReference {
            file: rel_path.to_string(),
            enclosing_symbol: call.enclosing_func_ck.clone(),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_callee.clone(),
            reason: UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "conflicting extern \"C\" linkage".to_string(),
            },
        })?;
        return Ok(());
    }

    // CPP-C21: Deduplicate positively compatible redeclarations; any >= 2 incompatible signatures -> AmbiguousTarget (O2!)
    let first_sig = cands[0].sig();
    for other in &cands[1..] {
        if !sigs_compatible(first_sig, other.sig()) {
            *is_complete = false;
            res.unresolved.try_push(UnresolvedReference {
                file: rel_path.to_string(),
                enclosing_symbol: call.enclosing_func_ck.clone(),
                line: call.line,
                kind: UnresolvedRefKind::Call,
                raw_target: call.raw_callee.clone(),
                reason: UnresolvedRefReason::AmbiguousTarget {
                    candidates: vec![cname.to_string()],
                },
            })?;
            return Ok(());
        }
    }

    let CppSigStatus::Supported { params, .. } = first_sig else {
        *is_complete = false;
        res.unresolved.try_push(UnresolvedReference {
            file: rel_path.to_string(),
            enclosing_symbol: call.enclosing_func_ck.clone(),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_callee.clone(),
            reason: UnresolvedRefReason::MacroOrCfgUnsupported,
        })?;
        return Ok(());
    };

    if !args_positively_match_params(&call.args, params) {
        *is_complete = false;
        res.unresolved.try_push(UnresolvedReference {
            file: rel_path.to_string(),
            enclosing_symbol: call.enclosing_func_ck.clone(),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_callee.clone(),
            reason: UnresolvedRefReason::DynamicCallee,
        })?;
        return Ok(());
    }

    // Locate eligible physical definitions (included headers + same-TU + .cpp external providers)
    // R03-A/B/C: Retain ALL visible/external physical definitions (including non-inline header defs
    // and tainted/unsupported defs) as competing candidates before verifying provider completeness!
    let mut candidates: Vec<ProviderDefEntry<'_>> = Vec::new();
    let mut seen_locs: BTreeSet<(&str, usize)> = BTreeSet::new();
    for oi in ordered_items {
        if let CppTopLevelItem::FuncDef(d) = oi.item {
            if !d.is_method
                && ns_visible_match(oi.file, &d.ns_scope, rel_path, target_ns)
                && d.name == cname
                && seen_locs.insert((oi.file, d.start_byte))
            {
                let tu_ext = ctx.extractions.get(oi.file);
                let prov_clean = tu_ext.is_some_and(|fe| !fe.has_parse_errors && !fe.has_unsupported_preproc);
                candidates.push(ProviderDefEntry {
                    file: oi.file,
                    def: d,
                    provider_tu_clean: prov_clean,
                    linkage_conflict: false,
                });
            }
        }
    }
    if let Some(ext_entries) = ctx.external_free(target_ns, &cname) {
        for entry in ext_entries {
            if seen_locs.insert((entry.file, entry.def.start_byte)) {
                candidates.push(entry.clone());
            } else if let Some(existing) = candidates
                .iter_mut()
                .find(|c| c.file == entry.file && c.def.start_byte == entry.def.start_byte)
            {
                existing.provider_tu_clean &= entry.provider_tu_clean;
                existing.linkage_conflict |= entry.linkage_conflict;
            }
        }
    }

    if candidates.is_empty() {
        res.waiters.record(&["sym:", &cname])?;
        *is_complete = false;
        res.unresolved.try_push(UnresolvedReference {
            file: rel_path.to_string(),
            enclosing_symbol: call.enclosing_func_ck.clone(),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_callee.clone(),
            reason: UnresolvedRefReason::SymbolNotFoundInModule,
        })?;
        return Ok(());
    }

    if candidates.len() > 1 {
        *is_complete = false;
        res.unresolved.try_push(UnresolvedReference {
            file: rel_path.to_string(),
            enclosing_symbol: call.enclosing_func_ck.clone(),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_callee.clone(),
            reason: UnresolvedRefReason::AmbiguousTarget {
                candidates: candidates
                    .iter()
                    .filter_map(|e| e.def.canonical_key.clone())
                    .collect(),
            },
        })?;
        return Ok(());
    }

    let entry = &candidates[0];
    let (target_file, target_def) = (entry.file, entry.def);
    let target_is_header = ctx
        .extractions
        .get(target_file)
        .is_some_and(|fe| fe.is_header);
    if !entry.provider_tu_clean
        || entry.linkage_conflict
        || (target_is_header && !target_def.is_inline)
        || (target_def.is_extern_c != any_ext_c)
        || target_def.is_template
        || target_def.is_conditional
        || target_def.has_parse_error
        || target_def.is_duplicate_in_file
        || target_def.has_unsupported_attr
        || !sigs_compatible(first_sig, &target_def.sig)
    {
        *is_complete = false;
        res.unresolved.try_push(UnresolvedReference {
            file: rel_path.to_string(),
            enclosing_symbol: call.enclosing_func_ck.clone(),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_callee.clone(),
            reason: UnresolvedRefReason::MacroOrCfgUnsupported,
        })?;
        return Ok(());
    }

    let Some(ref target_ck) = target_def.canonical_key else {
        *is_complete = false;
        res.unresolved.try_push(UnresolvedReference {
            file: rel_path.to_string(),
            enclosing_symbol: call.enclosing_func_ck.clone(),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_callee.clone(),
            reason: UnresolvedRefReason::UnrepresentableSymbolName,
        })?;
        return Ok(());
    };

    if !cpp_ck_is_durable(target_file, target_ck, ctx) {
        *is_complete = false;
        res.unresolved.try_push(UnresolvedReference {
            file: rel_path.to_string(),
            enclosing_symbol: call.enclosing_func_ck.clone(),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_callee.clone(),
            reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                candidates: vec![target_ck.clone()],
            },
        })?;
        return Ok(());
    }

    if target_file != rel_path {
        res.deps.record(&[target_file])?;
    }
    res.edges.try_push(PartitionEdge::new(
        caller_ck.to_string(),
        target_ck.clone(),
        RelationKind::Calls,
        prov,
        rel_path,
        call.line,
        vec![format!("{}()", call.raw_callee)],
    ))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn resolve_static_member_call(
    rel_path: &str,
    caller_ck: &str,
    call: &CppCallSite,
    cls_file: &str,
    ci: &CppClassInfo,
    mname: &str,
    ordered_items: &[OrderedTuItem<'_>],
    ctx: &GlobalCppContext<'_>,
    res: &mut CompactCppResolution,
    is_complete: &mut bool,
) -> Result<(), ResourceBudgetError> {
    let push_unres = |res: &mut CompactCppResolution,
                      is_complete: &mut bool,
                      reason: UnresolvedRefReason| {
        *is_complete = false;
        res.unresolved.try_push(UnresolvedReference {
            file: rel_path.to_string(),
            enclosing_symbol: call.enclosing_func_ck.clone(),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_callee.clone(),
            reason,
        })
    };

    if ci.is_template
        || ci.is_conditional
        || ci.has_parse_error
        || ci.has_unsupported_base
        || ci.has_friend_decl
        || ci.has_using_member_decl
        || ci.data_member_names.contains(mname)
        || ci.nested_type_names.contains(mname)
    {
        push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
        return Ok(());
    }

    let mut target_chain = ci.owner_class_chain.clone();
    target_chain.push(ci.name.clone());

    let mut decls: Vec<(&str, &CppFuncDeclInfo)> = Vec::new();
    let mut in_cls_defs: Vec<(&str, &CppFuncDefInfo)> = Vec::new();
    for oi in ordered_items {
        match oi.item {
            CppTopLevelItem::FuncDecl(d)
                if d.is_method
                    && d.ns_scope == ci.ns_scope
                    && d.owner_class_chain == target_chain
                    && d.name == mname =>
            {
                decls.push((oi.file, d));
            }
            CppTopLevelItem::FuncDef(d)
                if d.is_method
                    && !d.is_out_of_class_def
                    && d.ns_scope == ci.ns_scope
                    && d.owner_class_chain == target_chain
                    && d.name == mname =>
            {
                in_cls_defs.push((oi.file, d));
            }
            _ => {}
        }
    }

    let total_members = decls.len() + in_cls_defs.len();
    if total_members == 0 {
        push_unres(res, is_complete, UnresolvedRefReason::SymbolNotFoundInModule)?;
        return Ok(());
    }
    if total_members > 1 {
        push_unres(
            res,
            is_complete,
            UnresolvedRefReason::AmbiguousTarget {
                candidates: vec![format!("{}::{mname}", ci.name)],
            },
        )?;
        return Ok(());
    }

    let (is_static, access, sig, blocked) = if let Some((_, d)) = decls.first() {
        (
            d.is_static,
            d.access,
            &d.sig,
            d.is_template || d.is_deleted || d.is_defaulted || d.is_pure_virtual || d.is_conditional || d.has_parse_error,
        )
    } else {
        let (_, d) = in_cls_defs[0];
        (
            d.is_static,
            d.access,
            &d.sig,
            d.is_template || d.is_conditional || d.has_parse_error || d.is_duplicate_in_file,
        )
    };

    if !is_static || blocked {
        push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
        return Ok(());
    }

    let inside_same_class =
        call.enclosing_ns == ci.ns_scope && call.enclosing_class_chain == target_chain;
    if !inside_same_class && access != CppAccess::Public {
        push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
        return Ok(());
    }

    let CppSigStatus::Supported { params, .. } = sig else {
        push_unres(res, is_complete, UnresolvedRefReason::MacroOrCfgUnsupported)?;
        return Ok(());
    };
    if !args_positively_match_params(&call.args, params) {
        push_unres(res, is_complete, UnresolvedRefReason::DynamicCallee)?;
        return Ok(());
    }

    let mut defs: Vec<ProviderDefEntry<'_>> = Vec::new();
    let mut seen_locs: BTreeSet<(&str, usize)> = BTreeSet::new();
    for (f, d) in &in_cls_defs {
        if seen_locs.insert((*f, d.start_byte)) {
            let prov_clean = ctx
                .extractions
                .get(*f)
                .is_some_and(|fe| !fe.has_parse_errors && !fe.has_unsupported_preproc);
            defs.push(ProviderDefEntry {
                file: f,
                def: d,
                provider_tu_clean: prov_clean,
                linkage_conflict: false,
            });
        }
    }
    if let Some(ext_entries) = ctx.external_members(&ci.ns_scope, &target_chain, mname)
    {
        for entry in ext_entries {
            if seen_locs.insert((entry.file, entry.def.start_byte)) {
                defs.push(entry.clone());
            }
        }
    }
    if defs.is_empty() {
        push_unres(res, is_complete, UnresolvedRefReason::SymbolNotFoundInModule)?;
        return Ok(());
    }
    if defs.len() > 1 {
        let mut cands: Vec<String> = defs
            .iter()
            .filter_map(|d| d.def.canonical_key.clone())
            .collect();
        cands.sort();
        cands.dedup();
        push_unres(
            res,
            is_complete,
            UnresolvedRefReason::AmbiguousTarget { candidates: cands },
        )?;
        return Ok(());
    }
    let entry = &defs[0];
    let (target_file, target_def) = (entry.file, entry.def);
    if !entry.provider_tu_clean
        || entry.linkage_conflict
        || !sigs_compatible(sig, &target_def.sig)
        || target_def.is_template
        || target_def.is_conditional
        || target_def.has_parse_error
        || target_def.is_duplicate_in_file
        || target_def.has_unsupported_attr
    {
        push_unres(res, is_complete, UnresolvedRefReason::MacroOrCfgUnsupported)?;
        return Ok(());
    }
    let Some(ref target_ck) = target_def.canonical_key else {
        push_unres(res, is_complete, UnresolvedRefReason::UnrepresentableSymbolName)?;
        return Ok(());
    };
    if !cpp_ck_is_durable(target_file, target_ck, ctx) {
        push_unres(
            res,
            is_complete,
            UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                candidates: vec![target_ck.clone()],
            },
        )?;
        return Ok(());
    }
    if cls_file != rel_path {
        res.deps.record(&[cls_file])?;
    }
    if target_file != rel_path {
        res.deps.record(&[target_file])?;
    }
    res.edges.try_push(PartitionEdge::new(
        caller_ck.to_string(),
        target_ck.clone(),
        RelationKind::Calls,
        EdgeProvenanceKind::ModuleQualifiedCall,
        rel_path,
        call.line,
        vec![format!("{}()", call.raw_callee)],
    ))?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EnclosingStaticStatus {
    Static,
    NonStatic,
    Indeterminate,
}

fn effective_enclosing_static_status(
    ext: &CppFileExtraction,
    call: &CppCallSite,
    ordered_items: &[OrderedTuItem<'_>],
) -> EnclosingStaticStatus {
    if call.enclosing_is_static_method {
        return EnclosingStaticStatus::Static;
    }
    let Some(ref encl_ck) = call.enclosing_func_ck else {
        return EnclosingStaticStatus::Indeterminate;
    };
    let Some(fd) = ext.items.iter().find_map(|it| match it {
        CppTopLevelItem::FuncDef(d) if d.canonical_key.as_deref() == Some(encl_ck.as_str()) => {
            Some(d)
        }
        _ => None,
    }) else {
        return EnclosingStaticStatus::Indeterminate;
    };
    if !fd.is_out_of_class_def {
        return EnclosingStaticStatus::NonStatic;
    }
    let mut saw_static = false;
    let mut saw_non_static = false;
    for oi in ordered_items {
        if let CppTopLevelItem::FuncDecl(d) = oi.item {
            if d.is_method
                && d.ns_scope == fd.ns_scope
                && d.owner_class_chain == fd.owner_class_chain
                && d.name == fd.name
            {
                if d.is_conditional || d.has_parse_error {
                    return EnclosingStaticStatus::Indeterminate;
                }
                if d.is_static {
                    saw_static = true;
                } else {
                    saw_non_static = true;
                }
            }
        }
    }
    match (saw_static, saw_non_static) {
        (true, false) => EnclosingStaticStatus::Static,
        (false, true) => EnclosingStaticStatus::NonStatic,
        _ => EnclosingStaticStatus::Indeterminate,
    }
}

enum ClassScopeLookup {
    ProvablyAbsent,
    FoundInClass,
    Blocked(UnresolvedRefReason),
}

fn class_declares_nested_type_item(
    ns_scope: &[String],
    chain: &[String],
    mname: &str,
    ordered_items: &[OrderedTuItem<'_>],
) -> bool {
    ordered_items.iter().any(|oi| match oi.item {
        CppTopLevelItem::Class(c) => {
            c.ns_scope == ns_scope && c.owner_class_chain == chain && c.name == mname
        }
        CppTopLevelItem::TypeAlias(ta) => {
            ta.ns_scope == ns_scope && ta.owner_class_chain == chain && ta.name == mname
        }
        _ => false,
    })
}

fn lookup_in_class_hierarchy(
    call: &CppCallSite,
    mname: &str,
    ordered_items: &[OrderedTuItem<'_>],
    ctx: &GlobalCppContext<'_>,
) -> ClassScopeLookup {
    let Some(cls_name) = call.enclosing_class_chain.last() else {
        return ClassScopeLookup::Blocked(UnresolvedRefReason::DynamicReceiver);
    };
    let owner_chain = call.enclosing_class_chain[..call.enclosing_class_chain.len() - 1].to_vec();
    let cls_list: Vec<(&str, &CppClassInfo, usize)> = ordered_items
        .iter()
        .filter_map(|oi| match oi.item {
            CppTopLevelItem::Class(ci)
                if ci.has_body
                    && ci.ns_scope == call.enclosing_ns
                    && ci.owner_class_chain == owner_chain
                    && ci.name == *cls_name =>
            {
                Some((oi.file, ci, oi.ordinal))
            }
            _ => None,
        })
        .collect();
    if cls_list.is_empty() {
        return ClassScopeLookup::Blocked(UnresolvedRefReason::DynamicReceiver);
    }
    if cls_list.len() > 1 {
        let mut cands: Vec<String> = cls_list
            .iter()
            .map(|(_, c, _)| c.canonical_key.clone())
            .collect();
        cands.sort();
        cands.dedup();
        return ClassScopeLookup::Blocked(UnresolvedRefReason::AmbiguousTarget { candidates: cands });
    }

    let mut visited_keys = BTreeSet::new();
    let mut cur_opt = Some((cls_list[0].0, cls_list[0].1, cls_list[0].2));
    while let Some((cf, ci, ci_ord)) = cur_opt {
        if !visited_keys.insert(ci.canonical_key.clone())
            || ci.is_template
            || ci.is_conditional
            || ci.has_parse_error
            || ci.has_unsupported_base
            || ci.has_using_member_decl
            || ci.bases.len() > 1
        {
            return ClassScopeLookup::Blocked(UnresolvedRefReason::DynamicReceiver);
        }

        let mut chain = ci.owner_class_chain.clone();
        chain.push(ci.name.clone());
        if ci.data_member_names.contains(mname)
            || ci.nested_type_names.contains(mname)
            || class_declares_nested_type_item(&ci.ns_scope, &chain, mname, ordered_items)
        {
            return ClassScopeLookup::Blocked(UnresolvedRefReason::DynamicCallee);
        }

        let has_method = ordered_items.iter().any(|oi| match oi.item {
            CppTopLevelItem::FuncDecl(d) => {
                d.is_method
                    && d.ns_scope == ci.ns_scope
                    && d.owner_class_chain == chain
                    && d.name == mname
            }
            CppTopLevelItem::FuncDef(d) => {
                d.is_method
                    && d.ns_scope == ci.ns_scope
                    && d.owner_class_chain == chain
                    && d.name == mname
            }
            _ => false,
        });
        if has_method {
            return ClassScopeLookup::FoundInClass;
        }

        if ci.bases.is_empty() {
            cur_opt = None;
        } else {
            let bspec = &ci.bases[0];
            if bspec.is_virtual {
                return ClassScopeLookup::Blocked(UnresolvedRefReason::DynamicReceiver);
            }
            let Some(prev_ord) = ci_ord.checked_sub(1) else {
                return ClassScopeLookup::Blocked(UnresolvedRefReason::DynamicReceiver);
            };
            match resolve_class_in_tu(
                &bspec.raw_name,
                &ci.ns_scope,
                cf,
                ci.start_byte,
                Some(prev_ord),
                ordered_items,
                ctx,
            ) {
                ClassLookup::Unique(bf, bci, bord) => {
                    cur_opt = Some((bf, bci, bord));
                }
                ClassLookup::Ambiguous(cands) => {
                    return ClassScopeLookup::Blocked(UnresolvedRefReason::AmbiguousTarget {
                        candidates: cands,
                    });
                }
                ClassLookup::NotFound => {
                    return ClassScopeLookup::Blocked(UnresolvedRefReason::DynamicReceiver);
                }
            }
        }
    }
    if call.enclosing_class_chain.len() > 1 {
        return ClassScopeLookup::Blocked(UnresolvedRefReason::DynamicReceiver);
    }
    ClassScopeLookup::ProvablyAbsent
}

#[allow(clippy::too_many_arguments)]
fn resolve_unqualified_static_member_call(
    rel_path: &str,
    caller_ck: &str,
    call: &CppCallSite,
    mname: &str,
    ordered_items: &[OrderedTuItem<'_>],
    ctx: &GlobalCppContext<'_>,
    res: &mut CompactCppResolution,
    is_complete: &mut bool,
) -> Result<(), ResourceBudgetError> {
    let push_unres = |res: &mut CompactCppResolution,
                      is_complete: &mut bool,
                      reason: UnresolvedRefReason| {
        *is_complete = false;
        res.unresolved.try_push(UnresolvedReference {
            file: rel_path.to_string(),
            enclosing_symbol: call.enclosing_func_ck.clone(),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_callee.clone(),
            reason,
        })
    };

    let cls_name = call.enclosing_class_chain.last().unwrap();
    let owner_chain = call.enclosing_class_chain[..call.enclosing_class_chain.len() - 1].to_vec();
    let cls_cands: Vec<(&str, &CppClassInfo, usize)> = ordered_items
        .iter()
        .filter_map(|oi| match oi.item {
            CppTopLevelItem::Class(ci)
                if ci.has_body
                    && ci.ns_scope == call.enclosing_ns
                    && ci.owner_class_chain == owner_chain
                    && ci.name == *cls_name =>
            {
                Some((oi.file, ci, oi.ordinal))
            }
            _ => None,
        })
        .collect();
    if cls_cands.len() != 1 {
        push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
        return Ok(());
    }
    let (_, start_ci, start_ord) = cls_cands[0];

    let mut hierarchy: Vec<(&str, &CppClassInfo, bool, bool)> = Vec::new();
    let mut visited_keys = BTreeSet::new();
    let mut cur_opt = Some((cls_cands[0].0, start_ci, start_ord, true, false));
    while let Some((cf, ci, ci_ord, is_self, via_priv)) = cur_opt {
        if !visited_keys.insert(ci.canonical_key.clone())
            || ci.is_template
            || ci.is_conditional
            || ci.has_parse_error
            || ci.has_unsupported_base
            || ci.has_friend_decl
            || ci.has_using_member_decl
            || ci.bases.len() > 1
        {
            push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
            return Ok(());
        }
        hierarchy.push((cf, ci, is_self, via_priv));
        if ci.bases.is_empty() {
            cur_opt = None;
        } else {
            let bspec = &ci.bases[0];
            if bspec.is_virtual {
                push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
                return Ok(());
            }
            let Some(prev_ord) = ci_ord.checked_sub(1) else {
                push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
                return Ok(());
            };
            let next_via_priv = via_priv || bspec.access == CppAccess::Private;
            match resolve_class_in_tu(
                &bspec.raw_name,
                &ci.ns_scope,
                cf,
                ci.start_byte,
                Some(prev_ord),
                ordered_items,
                ctx,
            ) {
                ClassLookup::Unique(bf, bci, bord) => {
                    cur_opt = Some((bf, bci, bord, false, next_via_priv));
                }
                _ => {
                    push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
                    return Ok(());
                }
            }
        }
    }

    let mut winning: Option<(&str, &CppClassInfo, bool, bool)> = None;
    for &(hf, hci, is_self, via_priv) in &hierarchy {
        let mut hchain = hci.owner_class_chain.clone();
        hchain.push(hci.name.clone());
        if hci.data_member_names.contains(mname)
            || hci.nested_type_names.contains(mname)
            || class_declares_nested_type_item(&hci.ns_scope, &hchain, mname, ordered_items)
        {
            push_unres(res, is_complete, UnresolvedRefReason::DynamicCallee)?;
            return Ok(());
        }
        let has_m = ordered_items.iter().any(|oi| match oi.item {
            CppTopLevelItem::FuncDecl(d) => {
                d.is_method && d.ns_scope == hci.ns_scope && d.owner_class_chain == hchain && d.name == mname
            }
            CppTopLevelItem::FuncDef(d) => {
                d.is_method && d.ns_scope == hci.ns_scope && d.owner_class_chain == hchain && d.name == mname
            }
            _ => false,
        });
        if has_m {
            winning = Some((hf, hci, is_self, via_priv));
            break;
        }
    }

    let Some((win_file, win_ci, is_self, via_priv)) = winning else {
        push_unres(res, is_complete, UnresolvedRefReason::UnboundName)?;
        return Ok(());
    };

    let mut win_chain = win_ci.owner_class_chain.clone();
    win_chain.push(win_ci.name.clone());

    let mut decls: Vec<(&str, &CppFuncDeclInfo)> = Vec::new();
    let mut in_cls_defs: Vec<(&str, &CppFuncDefInfo)> = Vec::new();
    for oi in ordered_items {
        match oi.item {
            CppTopLevelItem::FuncDecl(d)
                if d.is_method
                    && d.ns_scope == win_ci.ns_scope
                    && d.owner_class_chain == win_chain
                    && d.name == mname =>
            {
                decls.push((oi.file, d));
            }
            CppTopLevelItem::FuncDef(d)
                if d.is_method
                    && !d.is_out_of_class_def
                    && d.ns_scope == win_ci.ns_scope
                    && d.owner_class_chain == win_chain
                    && d.name == mname =>
            {
                in_cls_defs.push((oi.file, d));
            }
            _ => {}
        }
    }

    if decls.len() + in_cls_defs.len() != 1 {
        push_unres(
            res,
            is_complete,
            UnresolvedRefReason::AmbiguousTarget {
                candidates: vec![format!("{}::{mname}", win_ci.name)],
            },
        )?;
        return Ok(());
    }

    let (is_static, access, sig, blocked) = if let Some((_, d)) = decls.first() {
        (
            d.is_static,
            d.access,
            &d.sig,
            d.is_template
                || d.is_deleted
                || d.is_defaulted
                || d.is_pure_virtual
                || d.is_virtual
                || d.is_override
                || d.is_conditional
                || d.has_parse_error
                || d.has_unsupported_attr
                || d.is_operator_or_special,
        )
    } else {
        let (_, d) = in_cls_defs[0];
        (
            d.is_static,
            d.access,
            &d.sig,
            d.is_template
                || d.is_virtual
                || d.is_override
                || d.is_conditional
                || d.has_parse_error
                || d.is_duplicate_in_file
                || d.has_unsupported_attr
                || d.is_operator_or_special,
        )
    };

    // Static member body cannot invoke non-static member without an object/this receiver!
    if !is_static || blocked || (!is_self && (via_priv || access == CppAccess::Private)) {
        push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
        return Ok(());
    }

    let CppSigStatus::Supported {
        params,
        is_volatile_method: false,
        ref_qualifier: None,
        is_variadic: false,
        has_default_arg: false,
        ..
    } = sig
    else {
        push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
        return Ok(());
    };

    if !args_positively_match_params(&call.args, params) {
        push_unres(res, is_complete, UnresolvedRefReason::DynamicCallee)?;
        return Ok(());
    }

    let mut defs: Vec<ProviderDefEntry<'_>> = Vec::new();
    let mut seen_locs: BTreeSet<(&str, usize)> = BTreeSet::new();
    for (f, d) in &in_cls_defs {
        if seen_locs.insert((*f, d.start_byte)) {
            let prov_clean = ctx
                .extractions
                .get(*f)
                .is_some_and(|fe| !fe.has_parse_errors && !fe.has_unsupported_preproc);
            defs.push(ProviderDefEntry {
                file: f,
                def: d,
                provider_tu_clean: prov_clean,
                linkage_conflict: false,
            });
        }
    }
    if let Some(ext_entries) = ctx.external_members(&win_ci.ns_scope, &win_chain, mname)
    {
        for entry in ext_entries {
            if seen_locs.insert((entry.file, entry.def.start_byte)) {
                defs.push(entry.clone());
            }
        }
    }
    if defs.is_empty() {
        push_unres(res, is_complete, UnresolvedRefReason::SymbolNotFoundInModule)?;
        return Ok(());
    }
    if defs.len() > 1 {
        let mut cands: Vec<String> = defs
            .iter()
            .filter_map(|d| d.def.canonical_key.clone())
            .collect();
        cands.sort();
        cands.dedup();
        push_unres(
            res,
            is_complete,
            UnresolvedRefReason::AmbiguousTarget { candidates: cands },
        )?;
        return Ok(());
    }
    let entry = &defs[0];
    let (target_file, target_def) = (entry.file, entry.def);
    if !entry.provider_tu_clean
        || entry.linkage_conflict
        || !sigs_compatible(sig, &target_def.sig)
        || target_def.is_template
        || target_def.is_conditional
        || target_def.has_parse_error
        || target_def.is_duplicate_in_file
        || target_def.has_unsupported_attr
    {
        push_unres(res, is_complete, UnresolvedRefReason::MacroOrCfgUnsupported)?;
        return Ok(());
    }
    let Some(ref target_ck) = target_def.canonical_key else {
        push_unres(res, is_complete, UnresolvedRefReason::UnrepresentableSymbolName)?;
        return Ok(());
    };

    if !cpp_ck_is_durable(target_file, target_ck, ctx) {
        push_unres(
            res,
            is_complete,
            UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                candidates: vec![target_ck.clone()],
            },
        )?;
        return Ok(());
    }
    if win_file != rel_path {
        res.deps.record(&[win_file])?;
    }
    if target_file != rel_path {
        res.deps.record(&[target_file])?;
    }
    // D-CPP-RES-PROV (Option A): Direct same-class static-to-static member binding;
    // does NOT assert an implicit `this` receiver.
    res.edges.try_push(PartitionEdge::new(
        caller_ck.to_string(),
        target_ck.clone(),
        RelationKind::Calls,
        EdgeProvenanceKind::SelfDirectMethodCall,
        rel_path,
        call.line,
        vec![format!("{}()", call.raw_callee)],
    ))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn resolve_same_class_member_call(
    rel_path: &str,
    caller_ck: &str,
    call: &CppCallSite,
    mname: &str,
    ordered_items: &[OrderedTuItem<'_>],
    ctx: &GlobalCppContext<'_>,
    res: &mut CompactCppResolution,
    is_complete: &mut bool,
) -> Result<(), ResourceBudgetError> {
    let push_unres = |res: &mut CompactCppResolution,
                      is_complete: &mut bool,
                      reason: UnresolvedRefReason| {
        *is_complete = false;
        res.unresolved.try_push(UnresolvedReference {
            file: rel_path.to_string(),
            enclosing_symbol: call.enclosing_func_ck.clone(),
            line: call.line,
            kind: UnresolvedRefKind::Call,
            raw_target: call.raw_callee.clone(),
            reason,
        })
    };

    if call.enclosing_class_chain.is_empty() || call.enclosing_is_static_method {
        push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
        return Ok(());
    }

    let cls_name = call.enclosing_class_chain.last().unwrap();
    let owner_chain = call.enclosing_class_chain[..call.enclosing_class_chain.len() - 1].to_vec();
    let cls_cands: Vec<(&str, &CppClassInfo, usize)> = ordered_items
        .iter()
        .filter_map(|oi| match oi.item {
            CppTopLevelItem::Class(ci)
                if ci.has_body
                    && ci.ns_scope == call.enclosing_ns
                    && ci.owner_class_chain == owner_chain
                    && ci.name == *cls_name =>
            {
                Some((oi.file, ci, oi.ordinal))
            }
            _ => None,
        })
        .collect();
    if cls_cands.len() != 1 {
        push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
        return Ok(());
    }
    let (_, start_ci, start_ord) = cls_cands[0];

    // Walk complete single-inheritance chain; collect ancestor classes (for inherited virtuality check)
    let mut hierarchy: Vec<(&str, &CppClassInfo, bool)> = Vec::new();
    let mut visited_keys = BTreeSet::new();
    let mut cur_opt = Some((cls_cands[0].0, start_ci, start_ord, true));
    while let Some((cf, ci, ci_ord, is_self)) = cur_opt {
        if !visited_keys.insert(ci.canonical_key.clone())
            || ci.is_template
            || ci.is_conditional
            || ci.has_parse_error
            || ci.has_unsupported_base
            || ci.has_friend_decl
            || ci.has_using_member_decl
            || ci.bases.len() > 1
        {
            push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
            return Ok(());
        }
        hierarchy.push((cf, ci, is_self));
        if ci.bases.is_empty() {
            cur_opt = None;
        } else {
            let bspec = &ci.bases[0];
            if bspec.is_virtual || bspec.access == CppAccess::Private {
                push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
                return Ok(());
            }
            let Some(prev_ord) = ci_ord.checked_sub(1) else {
                push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
                return Ok(());
            };
            match resolve_class_in_tu(
                &bspec.raw_name,
                &ci.ns_scope,
                cf,
                ci.start_byte,
                Some(prev_ord),
                ordered_items,
                ctx,
            ) {
                ClassLookup::Unique(bf, bci, bord) => {
                    cur_opt = Some((bf, bci, bord, false));
                }
                _ => {
                    push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
                    return Ok(());
                }
            }
        }
    }

    // Check inherited virtuality across the ENTIRE hierarchy (CPP-C25)!
    for (_, hci, _) in &hierarchy {
        let mut hchain = hci.owner_class_chain.clone();
        hchain.push(hci.name.clone());
        let has_virt = ordered_items.iter().any(|oi| match oi.item {
            CppTopLevelItem::FuncDecl(d) => {
                d.is_method
                    && d.ns_scope == hci.ns_scope
                    && d.owner_class_chain == hchain
                    && d.name == mname
                    && (d.is_virtual || d.is_override || d.is_pure_virtual)
            }
            CppTopLevelItem::FuncDef(d) => {
                d.is_method
                    && d.ns_scope == hci.ns_scope
                    && d.owner_class_chain == hchain
                    && d.name == mname
                    && (d.is_virtual || d.is_override)
            }
            _ => false,
        });
        if has_virt {
            push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
            return Ok(());
        }
    }

    // Find winning scope via C++ name hiding (first class in hierarchy declaring `mname`)
    let mut winning: Option<(&str, &CppClassInfo, bool)> = None;
    for &(hf, hci, is_self) in &hierarchy {
        if hci.data_member_names.contains(mname) || hci.nested_type_names.contains(mname) {
            // CPP-C22: derived data member / nested type hides base functions -> never fall through!
            push_unres(res, is_complete, UnresolvedRefReason::DynamicCallee)?;
            return Ok(());
        }
        let mut hchain = hci.owner_class_chain.clone();
        hchain.push(hci.name.clone());
        let has_m = ordered_items.iter().any(|oi| match oi.item {
            CppTopLevelItem::FuncDecl(d) => {
                d.is_method && d.ns_scope == hci.ns_scope && d.owner_class_chain == hchain && d.name == mname
            }
            CppTopLevelItem::FuncDef(d) => {
                d.is_method && d.ns_scope == hci.ns_scope && d.owner_class_chain == hchain && d.name == mname
            }
            _ => false,
        });
        if has_m {
            winning = Some((hf, hci, is_self));
            break;
        }
    }

    let Some((win_file, win_ci, is_self)) = winning else {
        push_unres(res, is_complete, UnresolvedRefReason::UnboundName)?;
        return Ok(());
    };

    let mut win_chain = win_ci.owner_class_chain.clone();
    win_chain.push(win_ci.name.clone());

    let mut decls: Vec<(&str, &CppFuncDeclInfo)> = Vec::new();
    let mut in_cls_defs: Vec<(&str, &CppFuncDefInfo)> = Vec::new();
    for oi in ordered_items {
        match oi.item {
            CppTopLevelItem::FuncDecl(d)
                if d.is_method
                    && d.ns_scope == win_ci.ns_scope
                    && d.owner_class_chain == win_chain
                    && d.name == mname =>
            {
                decls.push((oi.file, d));
            }
            CppTopLevelItem::FuncDef(d)
                if d.is_method
                    && !d.is_out_of_class_def
                    && d.ns_scope == win_ci.ns_scope
                    && d.owner_class_chain == win_chain
                    && d.name == mname =>
            {
                in_cls_defs.push((oi.file, d));
            }
            _ => {}
        }
    }

    if decls.len() + in_cls_defs.len() != 1 {
        push_unres(
            res,
            is_complete,
            UnresolvedRefReason::AmbiguousTarget {
                candidates: vec![format!("{}::{mname}", win_ci.name)],
            },
        )?;
        return Ok(());
    }

    let (is_static_target, access, sig, blocked) = if let Some((_, d)) = decls.first() {
        (
            d.is_static,
            d.access,
            &d.sig,
            d.is_template || d.is_deleted || d.is_defaulted || d.is_pure_virtual || d.is_conditional || d.has_parse_error,
        )
    } else {
        let (_, d) = in_cls_defs[0];
        (
            d.is_static,
            d.access,
            &d.sig,
            d.is_template || d.is_conditional || d.has_parse_error || d.is_duplicate_in_file,
        )
    };

    if blocked || (!is_self && access == CppAccess::Private) {
        push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
        return Ok(());
    }

    let CppSigStatus::Supported {
        params,
        is_const_method,
        is_volatile_method: false,
        ref_qualifier: None,
        is_variadic: false,
        has_default_arg: false,
        ..
    } = sig
    else {
        push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
        return Ok(());
    };

    if call.enclosing_is_const_method && !is_static_target && !*is_const_method {
        push_unres(res, is_complete, UnresolvedRefReason::DynamicReceiver)?;
        return Ok(());
    }

    if !args_positively_match_params(&call.args, params) {
        push_unres(res, is_complete, UnresolvedRefReason::DynamicCallee)?;
        return Ok(());
    }

    let mut defs: Vec<ProviderDefEntry<'_>> = Vec::new();
    let mut seen_locs: BTreeSet<(&str, usize)> = BTreeSet::new();
    for (f, d) in &in_cls_defs {
        if seen_locs.insert((*f, d.start_byte)) {
            let prov_clean = ctx
                .extractions
                .get(*f)
                .is_some_and(|fe| !fe.has_parse_errors && !fe.has_unsupported_preproc);
            defs.push(ProviderDefEntry {
                file: f,
                def: d,
                provider_tu_clean: prov_clean,
                linkage_conflict: false,
            });
        }
    }
    if let Some(ext_entries) = ctx.external_members(&win_ci.ns_scope, &win_chain, mname)
    {
        for entry in ext_entries {
            if seen_locs.insert((entry.file, entry.def.start_byte)) {
                defs.push(entry.clone());
            }
        }
    }
    if defs.is_empty() {
        push_unres(res, is_complete, UnresolvedRefReason::SymbolNotFoundInModule)?;
        return Ok(());
    }
    if defs.len() > 1 {
        let mut cands: Vec<String> = defs
            .iter()
            .filter_map(|d| d.def.canonical_key.clone())
            .collect();
        cands.sort();
        cands.dedup();
        push_unres(
            res,
            is_complete,
            UnresolvedRefReason::AmbiguousTarget { candidates: cands },
        )?;
        return Ok(());
    }
    let entry = &defs[0];
    let (target_file, target_def) = (entry.file, entry.def);
    if !entry.provider_tu_clean
        || entry.linkage_conflict
        || !sigs_compatible(sig, &target_def.sig)
        || target_def.is_template
        || target_def.is_conditional
        || target_def.has_parse_error
        || target_def.is_duplicate_in_file
        || target_def.has_unsupported_attr
    {
        push_unres(res, is_complete, UnresolvedRefReason::MacroOrCfgUnsupported)?;
        return Ok(());
    }
    let Some(ref target_ck) = target_def.canonical_key else {
        push_unres(res, is_complete, UnresolvedRefReason::UnrepresentableSymbolName)?;
        return Ok(());
    };

    if !cpp_ck_is_durable(target_file, target_ck, ctx) {
        push_unres(
            res,
            is_complete,
            UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                candidates: vec![target_ck.clone()],
            },
        )?;
        return Ok(());
    }
    if win_file != rel_path {
        res.deps.record(&[win_file])?;
    }
    if target_file != rel_path {
        res.deps.record(&[target_file])?;
    }
    res.edges.try_push(PartitionEdge::new(
        caller_ck.to_string(),
        target_ck.clone(),
        RelationKind::Calls,
        EdgeProvenanceKind::SelfDirectMethodCall,
        rel_path,
        call.line,
        vec![format!("{}()", call.raw_callee)],
    ))?;
    Ok(())
}

fn collect_tu_ordered_items_for_header<'a>(
    root_path: &'a str,
    root_ext: &'a CppFileExtraction,
    hdr_path: &'a str,
    ctx: &'a GlobalCppContext<'a>,
) -> Vec<OrderedTuItem<'a>> {
    let mut out = Vec::new();
    let mut visited = BTreeSet::new();
    visited.insert(root_path.to_string());
    let mut done = false;

    #[allow(clippy::too_many_arguments)]
    fn expand_header<'a>(
        cur_hdr: &'a str,
        target_hdr: &'a str,
        root_byte: usize,
        extractions: &'a dyn SummaryLookup<CppFileExtraction>,
        admitted_headers: &BTreeSet<String>,
        rejected_headers: &BTreeSet<String>,
        visited: &mut BTreeSet<String>,
        out: &mut Vec<OrderedTuItem<'a>>,
        done: &mut bool,
    ) {
        if *done {
            return;
        }
        let Some(ext) = extractions.get(cur_hdr) else {
            return;
        };
        let is_target = cur_hdr == target_hdr;
        for it in &ext.items {
            if *done {
                break;
            }
            if let CppTopLevelItem::Include(inc) = it {
                if !inc.is_conditional {
                    if let IncludeResolve::Admitted(sub) =
                        resolve_include_target_raw(cur_hdr, inc, admitted_headers, rejected_headers)
                    {
                        if visited.insert(sub.clone()) {
                            let sub_key = extractions.get_key_value(&sub).map(|(k, _)| k.as_str());
                            if let Some(sk) = sub_key {
                                let child_order_byte = if is_target { inc.start_byte } else { root_byte };
                                expand_header(
                                    sk,
                                    target_hdr,
                                    child_order_byte,
                                    extractions,
                                    admitted_headers,
                                    rejected_headers,
                                    visited,
                                    out,
                                    done,
                                );
                            }
                        }
                    }
                }
            } else {
                let ordinal = out.len();
                let eff_byte = if is_target {
                    item_start_byte(it)
                } else {
                    root_byte
                };
                out.push(OrderedTuItem {
                    file: cur_hdr,
                    root_order_byte: eff_byte,
                    ordinal,
                    item: it,
                });
            }
        }
        if is_target {
            *done = true;
        }
    }

    for it in &root_ext.items {
        if done {
            break;
        }
        if let CppTopLevelItem::Include(inc) = it {
            if !inc.is_conditional {
                if let IncludeResolve::Admitted(sub) =
                    resolve_include_target_raw(root_path, inc, &ctx.admitted_headers, ctx.rejected_headers)
                {
                    if visited.insert(sub.clone()) {
                        if let Some((sk, _)) = ctx.extractions.get_key_value(&sub) {
                            expand_header(
                                sk.as_str(),
                                hdr_path,
                                0,
                                ctx.extractions,
                                &ctx.admitted_headers,
                                ctx.rejected_headers,
                                &mut visited,
                                &mut out,
                                &mut done,
                            );
                        }
                    }
                }
            }
        } else {
            let ordinal = out.len();
            out.push(OrderedTuItem {
                file: root_path,
                root_order_byte: 0,
                ordinal,
                item: it,
            });
        }
    }
    out
}

fn build_header_site_prefix_items<'a>(
    tu_root: &'a str,
    hdr_path: &'a str,
    extractions: &'a dyn SummaryLookup<CppFileExtraction>,
    ctx: &'a GlobalCppContext<'a>,
) -> Option<(Vec<OrderedTuItem<'a>>, TuClosure)> {
    let root_ext = extractions.get(tu_root)?;
    let tu = collect_tu_closure(tu_root, extractions, ctx);
    if root_ext.has_parse_errors
        || root_ext.has_unsupported_preproc
        || tu.tainted_tous_wide
        || tu.earliest_unavailable_byte.is_some()
        || !tu.included_headers_order.iter().any(|h| h == hdr_path)
    {
        return None;
    }
    let prefix = collect_tu_ordered_items_for_header(tu_root, root_ext, hdr_path, ctx);
    Some((prefix, tu))
}

fn header_call_agrees(
    hdr_ext: &CppFileExtraction,
    edge: &PartitionEdge,
    prefix: &[OrderedTuItem<'_>],
    tu: &TuClosure,
    ctx: &GlobalCppContext<'_>,
    mut output: Option<&mut ResolverOutputAdmission>,
) -> Result<bool, ResourceBudgetError> {
    let ev_first = edge.evidence.first().map(String::as_str);
    let Some(call) = hdr_ext.calls.iter().find(|c| {
        c.line == edge.site_line
            && c.enclosing_func_ck.as_deref() == Some(&edge.src)
            && ev_first.is_none_or(|ev| ev == format!("{}()", c.raw_callee))
    }) else {
        return Ok(false);
    };
    if check_guard_collision(call, tu, ctx) {
        return Ok(false);
    }
    let _query = output.as_mut().map(|output| compact_driver::admit_call_query(output, call, ctx)).transpose()?;
    let mut simulated = cpp_resolution_rows(output.as_deref_mut())?;
    let mut complete = true;
    resolve_call_site(&hdr_ext.rel_path, hdr_ext, call, tu, prefix, ctx, &mut simulated, &mut complete)?;
    Ok(complete && simulated.unresolved.is_empty() && simulated.edges.iter().any(|e| {
        e.src == edge.src && e.dst == edge.dst && e.fields().relation == edge.fields().relation
            && e.fields().kind == edge.fields().kind
    }))
}

fn header_inheritance_agrees(
    hdr_ext: &CppFileExtraction,
    edge: &PartitionEdge,
    prefix: &[OrderedTuItem<'_>],
    ctx: &GlobalCppContext<'_>,
) -> bool {
    let Some(ci) = hdr_ext.items.iter().find_map(|it| match it {
        CppTopLevelItem::Class(c)
            if c.has_body && c.canonical_key == edge.src && c.line == edge.site_line =>
        {
            Some(c)
        }
        _ => None,
    }) else {
        return false;
    };
    let ev_first = edge.evidence.first().map(String::as_str);
    ci.bases.iter().any(|b| {
        ev_first.is_none_or(|ev| ev == format!("{} : {}", ci.name, b.raw_name))
            && matches!(
                resolve_class_in_tu(
                    &b.raw_name, &ci.ns_scope, &hdr_ext.rel_path, ci.start_byte, None, prefix, ctx,
                ),
                ClassLookup::Unique(_, target_ci, _) if target_ci.canonical_key == edge.dst
            )
    })
}

type HeaderIncluders = BTreeMap<String, BTreeSet<String>>;

fn collect_header_includers(
    ctx: &GlobalCppContext<'_>, mut admission: Option<&mut compact_driver::IncluderAdmission>,
) -> Result<HeaderIncluders, ResourceBudgetError> {
    let mut includers = HeaderIncluders::new();
    for (root, ext) in ctx.extractions.iter_items() {
        if ext.is_header {
            continue;
        }
        let _working = admission.as_mut().map(|admission| admission.tu(root, ctx)).transpose()?;
        let tu = collect_tu_closure(root, ctx.extractions, ctx);
        for header in tu.all_referenced_headers.into_iter().chain(tu.included_headers_order) {
            if includers.get(&header).is_some_and(|roots| roots.contains(root)) {
                continue;
            }
            if let Some(admission) = admission.as_mut() {
                admission.retain(&header, root)?;
            }
            includers.entry(header).or_default().insert(root.clone());
        }
    }
    Ok(includers)
}

fn filter_header_relationships(
    ext: &CppFileExtraction, resolved: &mut CompactCppResolution,
    includers: Option<&BTreeSet<String>>, ctx: &GlobalCppContext<'_>,
    mut governor: Option<&mut ResourceGovernor>,
) -> Result<(), ResourceBudgetError> {
    let mut output = governor.as_mut().map(|gov| ResolverOutputAdmission::new(gov)).transpose()?;
    let mut active: Vec<bool> = resolved.edges.iter().map(|edge| {
        matches!(edge.fields().relation, RelationKind::Calls | RelationKind::Inherits)
    }).collect();
    let mut remaining = active.iter().filter(|&&test| test).count();
    for root in includers.into_iter().flatten() {
        if remaining == 0 {
            break;
        }
        if root != &ext.rel_path {
            resolved.deps.record(&[root])?;
        }
        let _working = governor.as_mut().map(|gov| {
            compact_driver::admit_tu(root, ctx.extractions, &ctx.admitted_headers, ctx.rejected_headers, gov)
        }).transpose()?;
        let Some((prefix, tu)) = build_header_site_prefix_items(root, &ext.rel_path, ctx.extractions, ctx) else {
            active.fill(false);
            break;
        };
        for (edge, active) in resolved.edges.iter().zip(&mut active) {
            if !*active {
                continue;
            }
            let agree = if edge.fields().relation == RelationKind::Calls {
                header_call_agrees(ext, edge, &prefix, &tu, ctx, output.as_mut())?
            } else {
                header_inheritance_agrees(ext, edge, &prefix, ctx)
            };
            if !agree {
                *active = false;
                remaining -= 1;
            }
        }
    }
    let has_includers = includers.is_some_and(|roots| !roots.is_empty());
    let rejected = |edge: &PartitionEdge, index: usize| {
        matches!(edge.fields().relation, RelationKind::Calls | RelationKind::Inherits)
            && (!has_includers || !active[index])
    };
    for (index, edge) in resolved.edges.iter().enumerate() {
        if rejected(edge, index) {
            resolved.unresolved.try_push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(edge.src.clone()),
                line: edge.site_line,
                kind: if edge.fields().relation == RelationKind::Calls {
                    UnresolvedRefKind::Call
                } else {
                    UnresolvedRefKind::Inheritance
                },
                raw_target: edge.evidence.first().cloned().unwrap_or_else(|| edge.dst.clone()),
                reason: if has_includers {
                    UnresolvedRefReason::MacroOrCfgUnsupported
                } else {
                    UnresolvedRefReason::UnsupportedBuildConfig {
                        detail: "header-originating relationship lacks supporting C++ translation unit includer".to_owned(),
                    }
                },
            })?;
        }
    }
    let mut index = 0;
    resolved.edges.retain(|edge| {
        let keep = !rejected(edge, index);
        index += 1;
        keep
    });
    resolved.unresolved.sort_and_dedup();
    if let Some(summary) = &mut resolved.file_summary {
        summary.capability.unresolved_references = resolved.unresolved.len() as u32;
        if !resolved.unresolved.is_empty() {
            summary.resolution_completeness = IrResolutionCompleteness::ConservativeApproximate;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// CPPIRV v1 Cache Serialization (checked rkyv 0.8.18)
// ---------------------------------------------------------------------------

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Debug, Clone, PartialEq, Eq)]
pub(crate) struct CppFileExtractDto {
    pub rel_path: String,
    pub module_name: String,
    pub admission_rule_ver: u32,
    pub is_admitted: bool,
    pub is_header: bool,
    pub content_blake3: String,
    pub body_fp: String,
    pub provider_fp: String,
    pub resolution_fp: String,
    pub parse_status: u8,
    pub parse_error_count: u32,
    pub has_parse_errors: bool,
    pub canonical_guard_macro: Option<String>,
    pub has_pragma_once: bool,
    pub has_unsupported_preproc: bool,
    pub defined_macros: Vec<String>,
    pub undefd_macros: Vec<String>,
    pub referenced_idents: Vec<String>,
    pub conditional_idents: Vec<String>,
    pub includes: Vec<CppIncludeDto>,
    pub items: Vec<CppItemDto>,
    pub calls: Vec<CppCallDto>,
    pub symbols: Vec<CppSymDto>,
}

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Debug, Clone, PartialEq, Eq)]
pub(crate) struct CppIncludeDto {
    pub kind: u8,
    pub raw_text: String,
    pub line: u32,
    pub start_byte: u64,
    pub is_conditional: bool,
}

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Debug, Clone, PartialEq, Eq)]
pub(crate) struct CppBaseDto {
    pub raw_name: String,
    pub access: u8,
    pub is_virtual: bool,
}

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Debug, Clone, PartialEq, Eq)]
pub(crate) struct CppSigDto {
    pub supported: bool,
    pub return_type: Vec<u8>,
    pub params: Vec<Vec<u8>>,
    pub is_variadic: bool,
    pub has_default_arg: bool,
    pub is_const_method: bool,
    pub is_volatile_method: bool,
    pub ref_qualifier: Option<String>,
    pub reason: String,
}

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Debug, Clone, PartialEq, Eq)]
pub(crate) struct CppItemDto {
    pub tag: u8,
    pub ns_scope: Vec<String>,
    pub class_chain: Vec<String>,
    pub name: String,
    pub container_str: Option<String>,
    pub canonical_key: Option<String>,
    pub str_a: String,
    pub flags: u32,
    pub access: u8,
    pub start_byte: u64,
    pub end_byte: u64,
    pub line: u32,
    pub sig: Option<CppSigDto>,
    pub bases: Vec<CppBaseDto>,
    pub names_a: Vec<String>,
    pub names_b: Vec<String>,
    pub names_c: Vec<String>,
    pub ty: Vec<u8>,
}

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Debug, Clone, PartialEq, Eq)]
pub(crate) struct CppCallArgDto {
    pub tag: u8,
    pub scalar: u8,
    pub name: String,
    pub ty: Vec<u8>,
}

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Debug, Clone, PartialEq, Eq)]
pub(crate) struct CppCallDto {
    pub enclosing_func_ck: Option<String>,
    pub enclosing_ns: Vec<String>,
    pub enclosing_class_chain: Vec<String>,
    pub flags: u16,
    pub kind: u8,
    pub raw_callee: String,
    pub scope_segments: Vec<String>,
    pub callee_name: Option<String>,
    pub args: Vec<CppCallArgDto>,
    pub enclosing_call_targets: Vec<String>,
    pub line: u32,
    pub start_byte: u64,
}

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Debug, Clone, PartialEq, Eq)]
pub(crate) struct CppSymDto {
    pub canonical_key: String,
    pub name: String,
    pub container: Option<String>,
    pub qualified_name: String,
    pub kind: String,
    pub start_line: u32,
    pub end_line: u32,
    pub is_module: bool,
    pub is_type: bool,
    pub is_durable: bool,
    pub has_parse_error: bool,
    pub ast_v2_fp: Option<String>,
}

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Debug, Clone, PartialEq, Eq)]
struct CppNodeDto {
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
    is_type: bool,
    is_durable: bool,
    has_parse_error: bool,
    ast_v2_fp: Option<String>,
    resolution_fp: String,
}

impl CppNodeDto {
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


#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Debug, Clone, PartialEq, Eq)]
struct CppEdgeDto {
    src: String,
    dst: String,
    relation: u8,
    confidence: u8,
    prov_kind: u8,
    site_file: String,
    site_line: u32,
    evidence: Vec<String>,
}

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Debug, Clone, PartialEq, Eq)]
struct CppUnresDto {
    file: String,
    enclosing_symbol: Option<String>,
    line: u32,
    kind: u8,
    raw_target: String,
    reason_tag: u8,
    reason_text: String,
    candidates: Vec<String>,
}

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Debug, Clone, PartialEq, Eq)]
struct CppResolvedDto {
    nodes: Vec<CppNodeDto>,
    edges: Vec<CppEdgeDto>,
    unresolved: Vec<CppUnresDto>,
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

fn encode_scalar(s: CppScalarType) -> u8 {
    match s {
        CppScalarType::Bool => 0,
        CppScalarType::Char => 1,
        CppScalarType::SignedChar => 2,
        CppScalarType::UnsignedChar => 3,
        CppScalarType::Short => 4,
        CppScalarType::UnsignedShort => 5,
        CppScalarType::Int => 6,
        CppScalarType::UnsignedInt => 7,
        CppScalarType::Long => 8,
        CppScalarType::UnsignedLong => 9,
        CppScalarType::LongLong => 10,
        CppScalarType::UnsignedLongLong => 11,
        CppScalarType::Float => 12,
        CppScalarType::Double => 13,
        CppScalarType::LongDouble => 14,
    }
}

fn decode_scalar(v: u8) -> Result<CppScalarType, IrCacheError> {
    match v {
        0 => Ok(CppScalarType::Bool),
        1 => Ok(CppScalarType::Char),
        2 => Ok(CppScalarType::SignedChar),
        3 => Ok(CppScalarType::UnsignedChar),
        4 => Ok(CppScalarType::Short),
        5 => Ok(CppScalarType::UnsignedShort),
        6 => Ok(CppScalarType::Int),
        7 => Ok(CppScalarType::UnsignedInt),
        8 => Ok(CppScalarType::Long),
        9 => Ok(CppScalarType::UnsignedLong),
        10 => Ok(CppScalarType::LongLong),
        11 => Ok(CppScalarType::UnsignedLongLong),
        12 => Ok(CppScalarType::Float),
        13 => Ok(CppScalarType::Double),
        14 => Ok(CppScalarType::LongDouble),
        _ => Err(IrCacheError::Codec(format!("invalid CppScalarType {v}"))),
    }
}

fn encode_cpp_type(ty: &CppType, out: &mut Vec<u8>) {
    match ty {
        CppType::Void => out.push(0),
        CppType::Scalar {
            base,
            is_const,
            is_volatile,
        } => {
            out.push(1);
            out.push(encode_scalar(*base));
            out.push(u8::from(*is_const) | (u8::from(*is_volatile) << 1));
        }
        CppType::Pointer {
            pointee,
            is_const,
            is_volatile,
        } => {
            out.push(2);
            out.push(u8::from(*is_const) | (u8::from(*is_volatile) << 1));
            encode_cpp_type(pointee, out);
        }
        CppType::LValueRef { target } => {
            out.push(3);
            encode_cpp_type(target, out);
        }
        CppType::RValueRef { target } => {
            out.push(4);
            encode_cpp_type(target, out);
        }
        CppType::Named {
            raw_qualified,
            is_const,
            is_volatile,
        } => {
            out.push(5);
            out.push(u8::from(*is_const) | (u8::from(*is_volatile) << 1));
            let b = raw_qualified.as_bytes();
            out.extend_from_slice(&(b.len() as u32).to_le_bytes());
            out.extend_from_slice(b);
        }
        CppType::Unsupported => out.push(6),
    }
}

fn decode_cpp_type(bytes: &[u8], pos: &mut usize) -> Result<CppType, IrCacheError> {
    let tag = *bytes
        .get(*pos)
        .ok_or_else(|| IrCacheError::Codec("truncated CppType".to_string()))?;
    *pos += 1;
    match tag {
        0 => Ok(CppType::Void),
        1 => {
            let sc = decode_scalar(
                *bytes
                    .get(*pos)
                    .ok_or_else(|| IrCacheError::Codec("truncated scalar".to_string()))?,
            )?;
            let fl = *bytes
                .get(*pos + 1)
                .ok_or_else(|| IrCacheError::Codec("truncated scalar flags".to_string()))?;
            *pos += 2;
            Ok(CppType::Scalar {
                base: sc,
                is_const: (fl & 1) != 0,
                is_volatile: (fl & 2) != 0,
            })
        }
        2 => {
            let fl = *bytes
                .get(*pos)
                .ok_or_else(|| IrCacheError::Codec("truncated ptr flags".to_string()))?;
            *pos += 1;
            let pointee = decode_cpp_type(bytes, pos)?;
            Ok(CppType::Pointer {
                pointee: Box::new(pointee),
                is_const: (fl & 1) != 0,
                is_volatile: (fl & 2) != 0,
            })
        }
        3 => Ok(CppType::LValueRef {
            target: Box::new(decode_cpp_type(bytes, pos)?),
        }),
        4 => Ok(CppType::RValueRef {
            target: Box::new(decode_cpp_type(bytes, pos)?),
        }),
        5 => {
            let fl = *bytes
                .get(*pos)
                .ok_or_else(|| IrCacheError::Codec("truncated named flags".to_string()))?;
            *pos += 1;
            if *pos + 4 > bytes.len() {
                return Err(IrCacheError::Codec("truncated named len".to_string()));
            }
            let len = u32::from_le_bytes(bytes[*pos..*pos + 4].try_into().unwrap()) as usize;
            *pos += 4;
            if *pos + len > bytes.len() {
                return Err(IrCacheError::Codec("truncated named str".to_string()));
            }
            let raw = std::str::from_utf8(&bytes[*pos..*pos + len])
                .map_err(|_| IrCacheError::Codec("invalid utf8 in CppType::Named".to_string()))?
                .to_string();
            *pos += len;
            Ok(CppType::Named {
                raw_qualified: raw,
                is_const: (fl & 1) != 0,
                is_volatile: (fl & 2) != 0,
            })
        }
        6 => Ok(CppType::Unsupported),
        _ => Err(IrCacheError::Codec(format!("invalid CppType tag {tag}"))),
    }
}

#[cfg(any(test, feature = "compact-test-support"))]
fn encode_type_vec(ty: &CppType) -> Vec<u8> {
    let mut v = Vec::new();
    encode_cpp_type(ty, &mut v);
    v
}

fn decode_type_vec(v: &[u8]) -> Result<CppType, IrCacheError> {
    let mut pos = 0usize;
    let ty = decode_cpp_type(v, &mut pos)?;
    if pos != v.len() {
        return Err(IrCacheError::Codec("trailing bytes in CppType".to_string()));
    }
    Ok(ty)
}

#[cfg(any(test, feature = "compact-test-support"))]
fn encode_sig(sig: &CppSigStatus) -> CppSigDto {
    match sig {
        CppSigStatus::Supported {
            return_type,
            params,
            is_variadic,
            has_default_arg,
            is_const_method,
            is_volatile_method,
            ref_qualifier,
        } => CppSigDto {
            supported: true,
            return_type: encode_type_vec(return_type),
            params: params.iter().map(encode_type_vec).collect(),
            is_variadic: *is_variadic,
            has_default_arg: *has_default_arg,
            is_const_method: *is_const_method,
            is_volatile_method: *is_volatile_method,
            ref_qualifier: ref_qualifier.clone(),
            reason: String::new(),
        },
        CppSigStatus::Unsupported {
            is_variadic,
            has_default_arg,
            is_const_method,
            is_volatile_method,
            ref_qualifier,
            reason,
        } => CppSigDto {
            supported: false,
            return_type: Vec::new(),
            params: Vec::new(),
            is_variadic: *is_variadic,
            has_default_arg: *has_default_arg,
            is_const_method: *is_const_method,
            is_volatile_method: *is_volatile_method,
            ref_qualifier: ref_qualifier.clone(),
            reason: reason.clone(),
        },
    }
}

fn decode_sig(dto: CppSigDto) -> Result<CppSigStatus, IrCacheError> {
    if dto.supported {
        let return_type = decode_type_vec(&dto.return_type)?;
        let mut params = Vec::with_capacity(dto.params.len());
        for p in &dto.params {
            params.push(decode_type_vec(p)?);
        }
        Ok(CppSigStatus::Supported {
            return_type,
            params,
            is_variadic: dto.is_variadic,
            has_default_arg: dto.has_default_arg,
            is_const_method: dto.is_const_method,
            is_volatile_method: dto.is_volatile_method,
            ref_qualifier: dto.ref_qualifier,
        })
    } else {
        Ok(CppSigStatus::Unsupported {
            is_variadic: dto.is_variadic,
            has_default_arg: dto.has_default_arg,
            is_const_method: dto.is_const_method,
            is_volatile_method: dto.is_volatile_method,
            ref_qualifier: dto.ref_qualifier,
            reason: dto.reason,
        })
    }
}

#[cfg(any(test, feature = "compact-test-support"))]
fn encode_rkyv<T>(val: &T) -> Result<Vec<u8>, IrCacheError>
where
    T: for<'a> rkyv::Serialize<
        rkyv::api::high::HighSerializer<
            rkyv::util::AlignedVec,
            rkyv::ser::allocator::ArenaHandle<'a>,
            rkyv::rancor::Error,
        >,
    >,
{
    let aligned = rkyv::to_bytes::<rkyv::rancor::Error>(val)
        .map_err(|e| IrCacheError::Codec(format!("rkyv serialize failed: {e}")))?;
    Ok(aligned.to_vec())
}
#[cfg(any(test, feature = "compact-test-support"))]

fn decode_rkyv<T>(bytes: &[u8]) -> Result<T, IrCacheError>
where
    T: rkyv::Archive,
    T::Archived: for<'a> rkyv::bytecheck::CheckBytes<
            rkyv::api::high::HighValidator<'a, rkyv::rancor::Error>,
        > + rkyv::Deserialize<T, rkyv::api::high::HighDeserializer<rkyv::rancor::Error>>,
{
    let mut aligned = rkyv::util::AlignedVec::<16>::with_capacity(bytes.len());
    aligned.extend_from_slice(bytes);
    rkyv::from_bytes::<T, rkyv::rancor::Error>(&aligned)
        .map_err(|e| IrCacheError::Codec(format!("rkyv deserialize failed: {e}")))
}

crate::ir_cache::decode_heap_struct! {
    CppFileExtractDto => ArchivedCppFileExtractDto {
        rel_path, module_name, admission_rule_ver, is_admitted, is_header, content_blake3, body_fp, provider_fp,
        resolution_fp, parse_status, parse_error_count, has_parse_errors, canonical_guard_macro, has_pragma_once,
        has_unsupported_preproc, defined_macros, undefd_macros, referenced_idents, conditional_idents, includes,
        items, calls, symbols,
    };
    CppIncludeDto => ArchivedCppIncludeDto { kind, raw_text, line, start_byte, is_conditional };
    CppBaseDto => ArchivedCppBaseDto { raw_name, access, is_virtual };
    CppSigDto => ArchivedCppSigDto {
        supported, return_type, params, is_variadic, has_default_arg, is_const_method, is_volatile_method,
        ref_qualifier, reason,
    };
    CppItemDto => ArchivedCppItemDto {
        tag, ns_scope, class_chain, name, container_str, canonical_key, str_a, flags, access, start_byte, end_byte,
        line, sig, bases, names_a, names_b, names_c, ty,
    };
    CppCallArgDto => ArchivedCppCallArgDto { tag, scalar, name, ty };
    CppCallDto => ArchivedCppCallDto {
        enclosing_func_ck, enclosing_ns, enclosing_class_chain, flags, kind, raw_callee, scope_segments,
        callee_name, args, enclosing_call_targets, line, start_byte,
    };
    CppSymDto => ArchivedCppSymDto {
        canonical_key, name, container, qualified_name, kind, start_line, end_line, is_module, is_type, is_durable,
        has_parse_error, ast_v2_fp,
    };
    CppNodeDto => ArchivedCppNodeDto {
        canonical_key, file_path, module_name, container, name, qualified_name, kind, start_line, end_line,
        is_module, is_type, is_durable, has_parse_error, ast_v2_fp, resolution_fp,
    };
    CppEdgeDto => ArchivedCppEdgeDto { src, dst, relation, confidence, prov_kind, site_file, site_line, evidence };
    CppUnresDto => ArchivedCppUnresDto {
        file, enclosing_symbol, line, kind, raw_target, reason_tag, reason_text, candidates,
    };
    CppResolvedDto => ArchivedCppResolvedDto {
        nodes, edges, unresolved, rel_path, module_name, content_blake3, body_fp, resolution_fp, complete,
        parse_status, parse_error_count, unresolved_count, module_deps, waiters, known_rejected_headers,
    };
}

/// Owned bytes of `decode_type_vec` over an `n`-byte type encoding: every
/// byte can open at most one boxed `CppType`, and named spellings copy at
/// most `n` bytes.
fn cpp_type_vec_bytes(acc: &mut crate::ir_cache::DecodeBytes, n: usize) -> Result<(), ResourceBudgetError> {
    acc.rows::<CppType>(n)?;
    acc.add(n)
}

/// Owned bytes `decode_cpp_parsed_v1` allocates beyond the consumed DTO: the
/// include, item, call, argument, base, parameter and symbol vectors; decoded
/// types; the name and macro sets; parsed symbol keys and fingerprint text.
fn cpp_parsed_conversion_bytes(
    archived: &ArchivedCppFileExtractDto, acc: &mut crate::ir_cache::DecodeBytes,
) -> Result<(), ResourceBudgetError> {
    acc.rows::<CppIncludeSite>(archived.includes.len())?;
    acc.rows::<CppTopLevelItem>(archived.items.len())?;
    for item in archived.items.iter() {
        acc.rows::<CppBaseSpec>(item.bases.len())?;
        for names in [&item.names_a, &item.names_b, &item.names_c] {
            acc.collect_tree::<String, ()>(names.len())?;
        }
        if let Some(sig) = item.sig.as_ref() {
            cpp_type_vec_bytes(acc, sig.return_type.len())?;
            acc.rows::<CppType>(sig.params.len())?;
            sig.params.iter().try_for_each(|param| cpp_type_vec_bytes(acc, param.len()))?;
        }
        cpp_type_vec_bytes(acc, item.ty.len())?;
    }
    acc.rows::<CppCallSite>(archived.calls.len())?;
    for call in archived.calls.iter() {
        acc.rows::<CppCallArg>(call.args.len())?;
        call.args.iter().try_for_each(|arg| cpp_type_vec_bytes(acc, arg.ty.len()))?;
    }
    acc.rows::<CppSymbol>(archived.symbols.len())?;
    for symbol in archived.symbols.iter() {
        acc.text(&symbol.canonical_key)?;
        if let Some(fp) = symbol.ast_v2_fp.as_ref() {
            acc.add(fp.len())?;
            acc.add(32 + 16)?;
        }
    }
    for set in [&archived.defined_macros, &archived.undefd_macros, &archived.referenced_idents, &archived.conditional_idents] {
        acc.collect_tree::<String, ()>(set.len())?;
    }
    Ok(())
}

/// Owned bytes `decode_cpp_resolved_v1` and the caller's rejected-header set
/// allocate beyond the consumed DTO.
fn cpp_resolved_conversion_bytes(
    archived: &ArchivedCppResolvedDto, acc: &mut crate::ir_cache::DecodeBytes,
) -> Result<(), ResourceBudgetError> {
    acc.rows::<PartitionEdge>(archived.edges.len())?;
    acc.rows::<UnresolvedReference>(archived.unresolved.len())?;
    acc.sort_scratch::<UnresolvedReference>(archived.unresolved.len())?;
    acc.text(&archived.parse_status)?;
    acc.add("cpp".len() + 2 * "cpp_ast_v2_cross_file".len())?;
    acc.collect_tree::<String, ()>(archived.module_deps.len())?;
    acc.collect_tree::<String, ()>(archived.waiters.len())?;
    acc.collect_tree::<String, ()>(archived.known_rejected_headers.len())
}

fn decode_cpp_parsed_admitted(
    bytes: &[u8], max_blob_bytes: usize, max_total_bytes: usize, decoded_acc: &mut usize,
    gov: &mut ResourceGovernor, source: bool,
) -> Result<(CppFileExtraction, crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    let body = cpp_payload_body(bytes, max_blob_bytes, max_total_bytes, decoded_acc, "parsed")?;
    crate::ir_cache::decode_rkyv_admitted::<CppFileExtractDto, _, _>(
        body, usize::MAX, usize::MAX, &mut 0, gov, "cpp-cached-parsed", source,
        cpp_parsed_conversion_bytes, cpp_extraction_from_dto,
    )
}

fn decode_cpp_resolved_admitted(
    bytes: &[u8], max_blob_bytes: usize, max_total_bytes: usize, decoded_acc: &mut usize,
    gov: &mut ResourceGovernor,
) -> Result<((PerFileResolution, Vec<String>), crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    let body = cpp_payload_body(bytes, max_blob_bytes, max_total_bytes, decoded_acc, "resolved")?;
    crate::ir_cache::decode_rkyv_admitted::<CppResolvedDto, _, _>(
        body, usize::MAX, usize::MAX, &mut 0, gov, "cpp-cached-resolution", false,
        cpp_resolved_conversion_bytes, cpp_resolution_from_dto,
    )
}

/// Blob and aggregate caps plus the framed header of a stored C++ payload.
fn cpp_payload_body<'a>(
    bytes: &'a [u8], max_blob_bytes: usize, max_total_bytes: usize, decoded_acc: &mut usize, kind: &str,
) -> Result<&'a [u8], IrCacheError> {
    if bytes.len() > max_blob_bytes {
        return Err(IrCacheError::CapExceeded(format!("CPPIRV {kind} blob exceeds max_blob_bytes")));
    }
    *decoded_acc = decoded_acc.saturating_add(bytes.len());
    if *decoded_acc > max_total_bytes {
        return Err(IrCacheError::CapExceeded("CPPIRV total bytes exceed max_total_bytes".to_string()));
    }
    let (ver, body) = inspect_cpp_header(bytes)?;
    if ver != CPP_IR_CACHE_FORMAT_VER {
        return Err(IrCacheError::IncompatiblePartition(format!(
            "CPPIRV {kind} version {ver} != {CPP_IR_CACHE_FORMAT_VER}"
        )));
    }
    Ok(body)
}

/// Heap of a retained rejected-header set; the resolved decode admits it.
fn cpp_rejected_heap(set: &BTreeSet<String>) -> Result<usize, ResourceBudgetError> {
    let mut bytes = crate::ir_cache::DecodeBytes::default();
    bytes.tree::<String, ()>(set.len())?;
    set.iter().try_for_each(|path| bytes.add(path.capacity()))?;
    Ok(bytes.bytes())
}

/// Temporaries of the C++ fingerprint checks: the three fingerprint hex
/// strings alive within one condition, plus the longest `Debug` spelling of
/// an item or call and the longest canonical key, each built one at a time.
fn cpp_validation_bytes(ext: &CppFileExtraction) -> Result<usize, ResourceBudgetError> {
    let mut acc = crate::ir_cache::DecodeBytes::default();
    for _ in 0..3 {
        acc.grown_text(64)?;
    }
    let item = ext.items.iter().map(crate::ir_cache::debug_len).max().unwrap_or(0);
    let call = ext.calls.iter().map(crate::ir_cache::debug_len).max().unwrap_or(0);
    acc.grown_text(item.max(call))?;
    let mut longest = 0usize;
    for symbol in &ext.symbols {
        let len = symbol.key.canonical_parts().iter().try_fold(0usize, |n, part| {
            crate::partition_driver::add_work(n, part.len(), "cpp-cached-validation")
        })?;
        longest = longest.max(len);
    }
    acc.add(longest)?;
    Ok(acc.bytes())
}

fn inspect_cpp_header(bytes: &[u8]) -> Result<(u32, &[u8]), IrCacheError> {
    if bytes.len() < CPP_IR_CACHE_HEADER_LEN || &bytes[..8] != CPP_IR_CACHE_MAGIC {
        return Err(IrCacheError::Codec("invalid CPPIRV magic/header".to_string()));
    }
    let ver = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    Ok((ver, &bytes[CPP_IR_CACHE_HEADER_LEN..]))
}

type CacheBudget<'g> = crate::ir_cache::CacheEncodeBudget<'g>;
type CacheBudgetResult<T> = Result<T, crate::ir_cache::CompactCacheLoadError>;
use crate::ir_cache::BudgetClone;

/// Exact byte length written by `encode_cpp_type`.
fn cpp_type_encoded_len(ty: &CppType) -> usize {
    match ty {
        CppType::Void | CppType::Unsupported => 1,
        CppType::Scalar { .. } => 3,
        CppType::Pointer { pointee, .. } => 2 + cpp_type_encoded_len(pointee),
        CppType::LValueRef { target } | CppType::RValueRef { target } => 1 + cpp_type_encoded_len(target),
        CppType::Named { raw_qualified, .. } => 6 + raw_qualified.len(),
    }
}

fn encode_type_vec_budgeted(bg: &mut CacheBudget<'_>, ty: &CppType) -> CacheBudgetResult<Vec<u8>> {
    let len = cpp_type_encoded_len(ty);
    bg.admit(len)?;
    let mut out = Vec::new();
    out.try_reserve_exact(len).map_err(|_| IrCacheError::CapExceeded("C++ type encoding reserve failed".into()))?;
    encode_cpp_type(ty, &mut out);
    debug_assert_eq!(out.len(), len);
    Ok(out)
}

fn encode_sig_budgeted(bg: &mut CacheBudget<'_>, sig: &CppSigStatus) -> CacheBudgetResult<CppSigDto> {
    Ok(match sig {
        CppSigStatus::Supported {
            return_type, params, is_variadic, has_default_arg, is_const_method, is_volatile_method, ref_qualifier,
        } => CppSigDto {
            supported: true,
            return_type: encode_type_vec_budgeted(bg, return_type)?,
            params: bg.vec(params.iter(), encode_type_vec_budgeted)?,
            is_variadic: *is_variadic,
            has_default_arg: *has_default_arg,
            is_const_method: *is_const_method,
            is_volatile_method: *is_volatile_method,
            ref_qualifier: ref_qualifier.budget_clone(bg)?,
            reason: String::new(),
        },
        CppSigStatus::Unsupported {
            is_variadic, has_default_arg, is_const_method, is_volatile_method, ref_qualifier, reason,
        } => CppSigDto {
            supported: false,
            return_type: Vec::new(),
            params: Vec::new(),
            is_variadic: *is_variadic,
            has_default_arg: *has_default_arg,
            is_const_method: *is_const_method,
            is_volatile_method: *is_volatile_method,
            ref_qualifier: ref_qualifier.budget_clone(bg)?,
            reason: reason.budget_clone(bg)?,
        },
    })
}

fn encode_item_dto_budgeted(bg: &mut CacheBudget<'_>, it: &CppTopLevelItem) -> CacheBudgetResult<CppItemDto> {
    match it {
        CppTopLevelItem::Include(inc) => Ok(CppItemDto {
            tag: 0,
            ns_scope: Vec::new(),
            class_chain: Vec::new(),
            name: String::new(),
            container_str: None,
            canonical_key: None,
            str_a: inc.raw_text.budget_clone(bg)?,
            flags: u32::from(inc.is_conditional) | ((inc.kind as u32) << 1),
            access: 0,
            start_byte: inc.start_byte as u64,
            end_byte: 0,
            line: inc.line,
            sig: None,
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: Vec::new(),
        }),
        CppTopLevelItem::Class(c) => Ok(CppItemDto {
            tag: 1,
            ns_scope: c.ns_scope.budget_clone(bg)?,
            class_chain: c.owner_class_chain.budget_clone(bg)?,
            name: c.name.budget_clone(bg)?,
            container_str: c.container_str.budget_clone(bg)?,
            canonical_key: Some(c.canonical_key.budget_clone(bg)?),
            str_a: String::new(),
            flags: u32::from(c.is_struct)
                | (u32::from(c.is_union) << 1)
                | (u32::from(c.has_body) << 2)
                | (u32::from(c.is_template) << 3)
                | (u32::from(c.is_internal_linkage) << 4)
                | (u32::from(c.is_conditional) << 5)
                | (u32::from(c.has_parse_error) << 6)
                | (u32::from(c.has_unsupported_base) << 7)
                | (u32::from(c.has_friend_decl) << 8)
                | (u32::from(c.has_using_member_decl) << 9),
            access: 0,
            start_byte: c.start_byte as u64,
            end_byte: 0,
            line: c.line,
            sig: None,
            bases: bg.vec(c.bases.iter(), |bg, b| Ok(CppBaseDto {
                raw_name: b.raw_name.budget_clone(bg)?,
                access: b.access as u8,
                is_virtual: b.is_virtual,
            }))?,
            names_a: bg.vec(c.data_member_names.iter(), |bg, s| bg.string(s))?,
            names_b: bg.vec(c.nested_type_names.iter(), |bg, s| bg.string(s))?,
            names_c: bg.vec(c.operator_names.iter(), |bg, s| bg.string(s))?,
            ty: Vec::new(),
        }),
        CppTopLevelItem::TypeAlias(a) => Ok(CppItemDto {
            tag: 2,
            ns_scope: a.ns_scope.budget_clone(bg)?,
            class_chain: a.owner_class_chain.budget_clone(bg)?,
            name: a.name.budget_clone(bg)?,
            container_str: None,
            canonical_key: a.canonical_key.budget_clone(bg)?,
            str_a: a.target_raw.budget_clone(bg)?,
            flags: u32::from(a.is_template)
                | (u32::from(a.is_conditional) << 1)
                | (u32::from(a.has_parse_error) << 2),
            access: 0,
            start_byte: a.start_byte as u64,
            end_byte: 0,
            line: a.line,
            sig: None,
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: Vec::new(),
        }),
        CppTopLevelItem::FuncDecl(d) => Ok(CppItemDto {
            tag: 3,
            ns_scope: d.ns_scope.budget_clone(bg)?,
            class_chain: d.owner_class_chain.budget_clone(bg)?,
            name: d.name.budget_clone(bg)?,
            container_str: None,
            canonical_key: None,
            str_a: String::new(),
            flags: u32::from(d.is_method)
                | (u32::from(d.is_static) << 1)
                | (u32::from(d.is_inline) << 2)
                | (u32::from(d.is_extern_c) << 3)
                | (u32::from(d.is_virtual) << 4)
                | (u32::from(d.is_override) << 5)
                | (u32::from(d.is_final) << 6)
                | (u32::from(d.is_pure_virtual) << 7)
                | (u32::from(d.is_defaulted) << 8)
                | (u32::from(d.is_deleted) << 9)
                | (u32::from(d.is_template) << 10)
                | (u32::from(d.is_internal_linkage) << 11)
                | (u32::from(d.is_operator_or_special) << 12)
                | (u32::from(d.has_unsupported_attr) << 13)
                | (u32::from(d.is_conditional) << 14)
                | (u32::from(d.has_parse_error) << 15),
            access: d.access as u8,
            start_byte: d.start_byte as u64,
            end_byte: 0,
            line: d.line,
            sig: Some(encode_sig_budgeted(bg, &d.sig)?),
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: Vec::new(),
        }),
        CppTopLevelItem::FuncDef(d) => Ok(CppItemDto {
            tag: 4,
            ns_scope: d.ns_scope.budget_clone(bg)?,
            class_chain: d.owner_class_chain.budget_clone(bg)?,
            name: d.name.budget_clone(bg)?,
            container_str: None,
            canonical_key: d.canonical_key.budget_clone(bg)?,
            str_a: String::new(),
            flags: u32::from(d.is_method)
                | (u32::from(d.is_out_of_class_def) << 1)
                | (u32::from(d.is_static) << 2)
                | (u32::from(d.is_inline) << 3)
                | (u32::from(d.is_extern_c) << 4)
                | (u32::from(d.is_virtual) << 5)
                | (u32::from(d.is_override) << 6)
                | (u32::from(d.is_final) << 7)
                | (u32::from(d.is_template) << 8)
                | (u32::from(d.is_internal_linkage) << 9)
                | (u32::from(d.is_operator_or_special) << 10)
                | (u32::from(d.has_unsupported_attr) << 11)
                | (u32::from(d.is_conditional) << 12)
                | (u32::from(d.has_parse_error) << 13)
                | (u32::from(d.is_duplicate_in_file) << 14),
            access: d.access as u8,
            start_byte: d.start_byte as u64,
            end_byte: d.end_byte as u64,
            line: d.line,
            sig: Some(encode_sig_budgeted(bg, &d.sig)?),
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: Vec::new(),
        }),
        CppTopLevelItem::UsingDirective(u) => Ok(CppItemDto {
            tag: 5,
            ns_scope: u.enclosing_ns.budget_clone(bg)?,
            class_chain: Vec::new(),
            name: String::new(),
            container_str: None,
            canonical_key: None,
            str_a: u.target_ns.budget_clone(bg)?,
            flags: u32::from(u.is_conditional),
            access: 0,
            start_byte: u.start_byte as u64,
            end_byte: 0,
            line: 0,
            sig: None,
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: Vec::new(),
        }),
        CppTopLevelItem::UsingDecl(u) => Ok(CppItemDto {
            tag: 6,
            ns_scope: u.enclosing_ns.budget_clone(bg)?,
            class_chain: Vec::new(),
            name: u.local_name.budget_clone(bg)?,
            container_str: None,
            canonical_key: None,
            str_a: u.target_qualified.budget_clone(bg)?,
            flags: u32::from(u.is_conditional),
            access: 0,
            start_byte: u.start_byte as u64,
            end_byte: 0,
            line: 0,
            sig: None,
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: Vec::new(),
        }),
        CppTopLevelItem::NsAlias(a) => Ok(CppItemDto {
            tag: 7,
            ns_scope: a.enclosing_ns.budget_clone(bg)?,
            class_chain: Vec::new(),
            name: a.alias_name.budget_clone(bg)?,
            container_str: None,
            canonical_key: None,
            str_a: a.target_ns.budget_clone(bg)?,
            flags: u32::from(a.is_conditional),
            access: 0,
            start_byte: a.start_byte as u64,
            end_byte: 0,
            line: 0,
            sig: None,
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: Vec::new(),
        }),
        CppTopLevelItem::NonFuncDecl(v) => Ok(CppItemDto {
            tag: 8,
            ns_scope: v.ns_scope.budget_clone(bg)?,
            class_chain: Vec::new(),
            name: v.name.budget_clone(bg)?,
            container_str: None,
            canonical_key: None,
            str_a: String::new(),
            flags: u32::from(v.is_conditional),
            access: 0,
            start_byte: v.start_byte as u64,
            end_byte: 0,
            line: 0,
            sig: None,
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: encode_type_vec_budgeted(bg, &v.var_type)?,
        }),
        CppTopLevelItem::InlineNamespace { ns_scope, start_byte } => Ok(CppItemDto {
            tag: 9,
            ns_scope: ns_scope.budget_clone(bg)?,
            class_chain: Vec::new(),
            name: String::new(),
            container_str: None,
            canonical_key: None,
            str_a: String::new(),
            flags: 0,
            access: 0,
            start_byte: *start_byte as u64,
            end_byte: 0,
            line: 0,
            sig: None,
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: Vec::new(),
        }),
        CppTopLevelItem::UnsupportedPreprocOrStmt { start_byte, kind } => Ok(CppItemDto {
            tag: 10,
            ns_scope: Vec::new(),
            class_chain: Vec::new(),
            name: String::new(),
            container_str: None,
            canonical_key: None,
            str_a: kind.budget_clone(bg)?,
            flags: 0,
            access: 0,
            start_byte: *start_byte as u64,
            end_byte: 0,
            line: 0,
            sig: None,
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: Vec::new(),
        }),
        CppTopLevelItem::NamespaceDecl {
            ns_scope,
            name,
            start_byte,
            is_conditional,
        } => Ok(CppItemDto {
            tag: 11,
            ns_scope: ns_scope.budget_clone(bg)?,
            class_chain: Vec::new(),
            name: name.budget_clone(bg)?,
            container_str: None,
            canonical_key: None,
            str_a: String::new(),
            flags: u32::from(*is_conditional),
            access: 0,
            start_byte: *start_byte as u64,
            end_byte: 0,
            line: 0,
            sig: None,
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: Vec::new(),
        }),
    }
}

fn cpp_header() -> [u8; CPP_IR_CACHE_HEADER_LEN] {
    let mut header = [0u8; CPP_IR_CACHE_HEADER_LEN];
    header[..8].copy_from_slice(CPP_IR_CACHE_MAGIC);
    header[8..12].copy_from_slice(&CPP_IR_CACHE_FORMAT_VER.to_le_bytes());
    header
}

/// Budgeted `cpp_module_canonical_key`: the normalization temporaries are
/// admitted before they are made and released after they are dropped.
fn cpp_module_key_budgeted(bg: &mut CacheBudget<'_>, rel_path: &str) -> CacheBudgetResult<String> {
    const SUFFIX: &str = "::<module>#module";
    if rel_path.trim() == rel_path && !rel_path.contains('\\') && !rel_path.starts_with("./") {
        return bg.concat(&[rel_path, SUFFIX]);
    }
    let temporaries = rel_path.len().saturating_mul(2);
    bg.admit(temporaries)?;
    let normalized = crate::cc_preproc::normalize_cc_rel_path(rel_path);
    let key = bg.concat(&[&normalized, SUFFIX]);
    drop(normalized);
    bg.release(temporaries);
    key
}

fn cpp_parsed_dto_budgeted(bg: &mut CacheBudget<'_>, ext: &CppFileExtraction) -> CacheBudgetResult<CppFileExtractDto> {
    Ok(CppFileExtractDto {
        rel_path: bg.string(&ext.rel_path)?,
        module_name: bg.string(&ext.module_name)?,
        admission_rule_ver: ext.admission_rule_ver,
        is_admitted: ext.is_admitted,
        is_header: ext.is_header,
        content_blake3: bg.string(&ext.content_blake3)?,
        body_fp: bg.string(&ext.body_fp)?,
        provider_fp: bg.string(&ext.provider_fp)?,
        resolution_fp: bg.string(&ext.resolution_fp)?,
        parse_status: match ext.parse_status {
            CppParseStatus::Ok => 0,
            CppParseStatus::PartialError => 1,
            CppParseStatus::Error => 2,
            CppParseStatus::Unavailable => 3,
        },
        parse_error_count: ext.parse_error_count,
        has_parse_errors: ext.has_parse_errors,
        canonical_guard_macro: ext.canonical_guard_macro.budget_clone(bg)?,
        has_pragma_once: ext.has_pragma_once,
        has_unsupported_preproc: ext.has_unsupported_preproc,
        defined_macros: bg.vec(ext.defined_macros.iter(), |bg, s| bg.string(s))?,
        undefd_macros: bg.vec(ext.undefd_macros.iter(), |bg, s| bg.string(s))?,
        referenced_idents: bg.vec(ext.referenced_idents.iter(), |bg, s| bg.string(s))?,
        conditional_idents: bg.vec(ext.conditional_idents.iter(), |bg, s| bg.string(s))?,
        includes: bg.vec(ext.includes.iter(), |bg, i| Ok(CppIncludeDto {
            kind: i.kind as u8,
            raw_text: bg.string(&i.raw_text)?,
            line: i.line,
            start_byte: i.start_byte as u64,
            is_conditional: i.is_conditional,
        }))?,
        items: bg.vec(ext.items.iter(), encode_item_dto_budgeted)?,
        calls: bg.vec(ext.calls.iter(), |bg, c| {
            let flags = u16::from(c.enclosing_is_const_method)
                | (u16::from(c.enclosing_is_static_method) << 1)
                | (u16::from(c.enclosing_is_internal_linkage) << 2)
                | (u16::from(c.enclosing_has_parse_error) << 3)
                | (u16::from(c.enclosing_is_conditional) << 4)
                | (u16::from(c.is_global_qualified) << 5)
                | (u16::from(c.shadowed_by_local) << 6)
                | (u16::from(c.shadowed_by_param) << 7)
                | (u16::from(c.shadowed_as_non_func_local) << 8)
                | (u16::from(c.in_conditional) << 9)
                | (u16::from(c.has_parse_error) << 10);
            Ok(CppCallDto {
                enclosing_func_ck: c.enclosing_func_ck.budget_clone(bg)?,
                enclosing_ns: c.enclosing_ns.budget_clone(bg)?,
                enclosing_class_chain: c.enclosing_class_chain.budget_clone(bg)?,
                flags,
                kind: c.kind as u8,
                raw_callee: c.raw_callee.budget_clone(bg)?,
                scope_segments: c.scope_segments.budget_clone(bg)?,
                callee_name: c.callee_name.budget_clone(bg)?,
                args: bg.vec(c.args.iter(), |bg, a| Ok(match a {
                    CppCallArg::ScalarLiteral(s) => CppCallArgDto {
                        tag: 0, scalar: encode_scalar(*s), name: String::new(), ty: Vec::new(),
                    },
                    CppCallArg::ScalarIdent { name, ty } => CppCallArgDto {
                        tag: 1, scalar: 0, name: name.budget_clone(bg)?, ty: encode_type_vec_budgeted(bg, ty)?,
                    },
                    CppCallArg::NonScalarIdent { name, ty } => CppCallArgDto {
                        tag: 2, scalar: 0, name: name.budget_clone(bg)?, ty: encode_type_vec_budgeted(bg, ty)?,
                    },
                    CppCallArg::Unsupported => CppCallArgDto {
                        tag: 3, scalar: 0, name: String::new(), ty: Vec::new(),
                    },
                }))?,
                line: c.line,
                start_byte: c.start_byte as u64,
                enclosing_call_targets: c.enclosing_call_targets.budget_clone(bg)?,
            })
        })?,
        symbols: bg.vec(ext.symbols.iter(), |bg, s| Ok(CppSymDto {
            canonical_key: bg.concat(&s.key.canonical_parts())?,
            name: bg.string(&s.name)?,
            container: bg.opt_string(s.container.as_deref())?,
            qualified_name: bg.string(&s.qualified_name)?,
            kind: bg.string(&s.kind)?,
            start_line: s.start_line,
            end_line: s.end_line,
            is_module: s.identity_kind == NodeIdentityKind::Module,
            is_type: false,
            is_durable: s.identity_stability == IrIdentityStability::DurableCanonical,
            has_parse_error: s.has_parse_error,
            ast_v2_fp: s.fingerprint.as_ref().map(|f| bg.fingerprint_storage(f)).transpose()?,
        }))?,
    })
}

fn encode_cpp_parsed_admitted(
    ext: &CppFileExtraction,
    gov: &mut ResourceGovernor,
) -> CacheBudgetResult<(Vec<u8>, crate::resource::AdmissionGuard)> {
    let mut bg = CacheBudget::new(gov, "cpp-cache-parsed-dto")?;
    let dto = cpp_parsed_dto_budgeted(&mut bg, ext)?;
    let encoded = bg.encode(&dto, &cpp_header());
    drop(dto);
    drop(bg);
    encoded
}

/// Budgeted twin of `cpp_declaration_nodes`.
fn cpp_declaration_nodes_budgeted(
    bg: &mut CacheBudget<'_>,
    rel_path: &str,
    ext: &CppFileExtraction,
) -> CacheBudgetResult<Vec<CppNodeDto>> {
    let sources = std::iter::once(None).chain(ext.symbols.iter().map(Some));
    bg.vec_counted(ext.symbols.len() + 1, sources, |bg, symbol| {
        let key = match symbol {
            Some(symbol) => bg.concat(&symbol.key.canonical_parts())?,
            None => cpp_module_key_budgeted(bg, rel_path)?,
        };
        let fingerprint = symbol
            .and_then(|symbol| symbol.fingerprint.as_ref())
            .map(|value| bg.fingerprint_storage(value))
            .transpose()?;
        let fields = cpp_node_fields(ext, &key, symbol, fingerprint.as_deref());
        let node = CppNodeDto {
            file_path: bg.string(rel_path)?,
            module_name: bg.string(fields.module_name)?,
            container: bg.opt_string(fields.container)?,
            name: bg.string(fields.name)?,
            qualified_name: bg.string(fields.qualified_name)?,
            kind: bg.string(fields.kind)?,
            start_line: fields.start_line,
            end_line: fields.end_line,
            is_module: fields.identity_kind == NodeIdentityKind::Module,
            is_type: false,
            is_durable: fields.identity_stability == IrIdentityStability::DurableCanonical,
            has_parse_error: fields.has_parse_error,
            resolution_fp: bg.string(fields.resolution_fp)?,
            ast_v2_fp: None,
            canonical_key: String::new(),
        };
        Ok(CppNodeDto { ast_v2_fp: fingerprint, canonical_key: key, ..node })
    })
}

fn cpp_unresolved_dto(bg: &mut CacheBudget<'_>, u: &UnresolvedReference) -> CacheBudgetResult<CppUnresDto> {
    let (reason_tag, reason_text, candidates) = match &u.reason {
        UnresolvedRefReason::ExternalOrMissingModule => (0, String::new(), Vec::new()),
        UnresolvedRefReason::SymbolNotFoundInModule => (1, String::new(), Vec::new()),
        UnresolvedRefReason::UnboundName => (2, String::new(), Vec::new()),
        UnresolvedRefReason::DynamicCallee => (3, String::new(), Vec::new()),
        UnresolvedRefReason::AmbiguousTarget { candidates } => (4, String::new(), bg.strings(candidates)?),
        UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } => (5, String::new(), bg.strings(candidates)?),
        UnresolvedRefReason::ParseErrorInSite => (6, String::new(), Vec::new()),
        UnresolvedRefReason::ReExportCycle => (7, String::new(), Vec::new()),
        UnresolvedRefReason::UnsupportedBuildConfig { detail } => (8, bg.string(detail)?, Vec::new()),
        UnresolvedRefReason::MacroOrCfgUnsupported => (9, String::new(), Vec::new()),
        UnresolvedRefReason::DynamicReceiver => (10, String::new(), Vec::new()),
        _ => (11, String::new(), Vec::new()),
    };
    Ok(CppUnresDto {
        file: bg.string(&u.file)?,
        enclosing_symbol: bg.opt_string(u.enclosing_symbol.as_deref())?,
        line: u.line,
        kind: match u.kind {
            UnresolvedRefKind::Import => 0,
            UnresolvedRefKind::Call => 1,
            UnresolvedRefKind::Inheritance => 2,
            UnresolvedRefKind::Reference => 3,
        },
        raw_target: bg.string(&u.raw_target)?,
        reason_tag,
        reason_text,
        candidates,
    })
}

/// Governed C++ cache row. Metadata, the parsed payload, declaration nodes and
/// the resolved payload are each admitted before allocation.
fn encode_cache_row_admitted(
    rel_path: &str, ext: &CppFileExtraction,
    res: &PerFileResolution<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>, impl DependencyKeyRows>,
    rejected: &BTreeSet<String>,
    gov: &mut ResourceGovernor,
) -> CacheBudgetResult<crate::ir_cache::AdmittedCacheRow> {
    let summary = res.file_summary.as_ref().ok_or_else(|| {
        IrCacheError::Integrity(format!("missing FileIrSummary for '{rel_path}'"))
    })?;
    let mut meta = CacheBudget::new(gov, "cpp-cache-row-meta")?;
    let row_path = meta.string(rel_path)?;
    let content_blake3 = meta.string(&summary.content_blake3)?;
    let body_fp = meta.string(&ext.body_fp)?;
    let file_resolution_fp = meta.string(&ext.provider_fp)?;
    let resolution_fp = meta.string(&ext.resolution_fp)?;
    let parse_status = meta.string(&summary.capability.parse_status)?;
    let forward_file_deps = meta.tree_set(res.deps.keys().map(String::as_str))?;
    let unresolved_waiter_keys = meta.tree_set(res.waiters.keys().map(String::as_str))?;
    let meta_guard = meta.into_guard();
    let (parsed_payload, parsed_guard) = encode_cpp_parsed_admitted(ext, gov)?;
    let mut bg = CacheBudget::new(gov, "cpp-cache-resolved-dto")?;
    let dto = CppResolvedDto {
        nodes: cpp_declaration_nodes_budgeted(&mut bg, rel_path, ext)?,
        edges: bg.vec(res.edges.as_ref().iter(), |bg, e| Ok(CppEdgeDto {
            src: bg.string(&e.src)?,
            dst: bg.string(&e.dst)?,
            relation: match e.fields().relation {
                RelationKind::Calls => 0,
                RelationKind::ImportsFrom => 1,
                RelationKind::Inherits => 2,
                _ => 255,
            },
            confidence: e.fields().confidence as u8,
            prov_kind: match e.fields().kind {
                EdgeProvenanceKind::RelativeImportModule => 0,
                EdgeProvenanceKind::LexicalDirectCall => 1,
                EdgeProvenanceKind::ImportedDirectCall => 2,
                EdgeProvenanceKind::ModuleQualifiedCall => 3,
                EdgeProvenanceKind::SelfDirectMethodCall => 4,
                EdgeProvenanceKind::ExplicitClassBase => 5,
                _ => 255,
            },
            site_file: bg.string(&e.site_file)?,
            site_line: e.site_line,
            evidence: bg.strings(&e.evidence)?,
        }))?,
        unresolved: bg.vec(res.unresolved.as_ref().iter(), cpp_unresolved_dto)?,
        rel_path: bg.string(&summary.rel_path)?,
        module_name: bg.string(&summary.module_name)?,
        content_blake3: bg.string(&summary.content_blake3)?,
        body_fp: bg.string(&summary.body_fp)?,
        resolution_fp: bg.string(&summary.resolution_fp)?,
        complete: summary.resolution_completeness == IrResolutionCompleteness::Complete,
        parse_status: bg.string(&summary.capability.parse_status)?,
        parse_error_count: summary.parse_error_count,
        unresolved_count: summary.capability.unresolved_references,
        module_deps: bg.vec_counted(res.deps.keys().count(), res.deps.keys(), |bg, d| bg.string(d))?,
        waiters: bg.vec_counted(res.waiters.keys().count(), res.waiters.keys(), |bg, w| bg.string(w))?,
        known_rejected_headers: bg.vec(rejected.iter(), |bg, h| bg.string(h))?,
    };
    let encoded = bg.encode(&dto, &cpp_header());
    drop(dto);
    drop(bg);
    let (resolved_payload, resolved_guard) = encoded?;
    crate::ir_cache::AdmittedCacheRow::new(
        ExportedPartitionFile {
            rel_path: row_path,
            partition: "cpp",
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
    rel_path: &str, ext: &CppFileExtraction, res: &PerFileResolution<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>, impl DependencyKeyRows>,
    rejected: &BTreeSet<String>,
) -> Result<ExportedPartitionFile, IrCacheError> {
    let summary = res.file_summary.as_ref().ok_or_else(|| {
        IrCacheError::Integrity(format!("missing FileIrSummary for '{rel_path}'"))
    })?;
    let parsed_payload = encode_cpp_parsed_v1(ext)?;
    let resolved_payload = encode_cpp_resolved_v1(res, rejected)?;
    Ok(ExportedPartitionFile {
        rel_path: rel_path.to_owned(),
        partition: "cpp",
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
fn encode_cpp_parsed_v1(ext: &CppFileExtraction) -> Result<Vec<u8>, IrCacheError> {
    let dto = CppFileExtractDto {
        rel_path: ext.rel_path.clone(),
        module_name: ext.module_name.clone(),
        admission_rule_ver: ext.admission_rule_ver,
        is_admitted: ext.is_admitted,
        is_header: ext.is_header,
        content_blake3: ext.content_blake3.clone(),
        body_fp: ext.body_fp.clone(),
        provider_fp: ext.provider_fp.clone(),
        resolution_fp: ext.resolution_fp.clone(),
        parse_status: match ext.parse_status {
            CppParseStatus::Ok => 0,
            CppParseStatus::PartialError => 1,
            CppParseStatus::Error => 2,
            CppParseStatus::Unavailable => 3,
        },
        parse_error_count: ext.parse_error_count,
        has_parse_errors: ext.has_parse_errors,
        canonical_guard_macro: ext.canonical_guard_macro.clone(),
        has_pragma_once: ext.has_pragma_once,
        has_unsupported_preproc: ext.has_unsupported_preproc,
        defined_macros: ext.defined_macros.iter().cloned().collect(),
        undefd_macros: ext.undefd_macros.iter().cloned().collect(),
        referenced_idents: ext.referenced_idents.iter().cloned().collect(),
        conditional_idents: ext.conditional_idents.iter().cloned().collect(),
        includes: ext
            .includes
            .iter()
            .map(|i| CppIncludeDto {
                kind: i.kind as u8,
                raw_text: i.raw_text.clone(),
                line: i.line,
                start_byte: i.start_byte as u64,
                is_conditional: i.is_conditional,
            })
            .collect(),
        items: ext.items.iter().map(encode_item_dto).collect(),
        calls: ext
            .calls
            .iter()
            .map(|c| {
                let flags = u16::from(c.enclosing_is_const_method)
                    | (u16::from(c.enclosing_is_static_method) << 1)
                    | (u16::from(c.enclosing_is_internal_linkage) << 2)
                    | (u16::from(c.enclosing_has_parse_error) << 3)
                    | (u16::from(c.enclosing_is_conditional) << 4)
                    | (u16::from(c.is_global_qualified) << 5)
                    | (u16::from(c.shadowed_by_local) << 6)
                    | (u16::from(c.shadowed_by_param) << 7)
                    | (u16::from(c.shadowed_as_non_func_local) << 8)
                    | (u16::from(c.in_conditional) << 9)
                    | (u16::from(c.has_parse_error) << 10);
                CppCallDto {
                    enclosing_func_ck: c.enclosing_func_ck.clone(),
                    enclosing_ns: c.enclosing_ns.clone(),
                    enclosing_class_chain: c.enclosing_class_chain.clone(),
                    flags,
                    kind: c.kind as u8,
                    raw_callee: c.raw_callee.clone(),
                    scope_segments: c.scope_segments.clone(),
                    callee_name: c.callee_name.clone(),
                    args: c
                        .args
                        .iter()
                        .map(|a| match a {
                            CppCallArg::ScalarLiteral(s) => CppCallArgDto {
                                tag: 0,
                                scalar: encode_scalar(*s),
                                name: String::new(),
                                ty: Vec::new(),
                            },
                            CppCallArg::ScalarIdent { name, ty } => CppCallArgDto {
                                tag: 1,
                                scalar: 0,
                                name: name.clone(),
                                ty: encode_type_vec(ty),
                            },
                            CppCallArg::NonScalarIdent { name, ty } => CppCallArgDto {
                                tag: 2,
                                scalar: 0,
                                name: name.clone(),
                                ty: encode_type_vec(ty),
                            },
                            CppCallArg::Unsupported => CppCallArgDto {
                                tag: 3,
                                scalar: 0,
                                name: String::new(),
                                ty: Vec::new(),
                            },
                        })
                        .collect(),
                    line: c.line,
                    start_byte: c.start_byte as u64,
                    enclosing_call_targets: c.enclosing_call_targets.clone(),
                }
            })
            .collect(),
        symbols: ext
            .symbols
            .iter()
            .map(|s| CppSymDto {
                canonical_key: s.key.to_canonical_string(),
                name: s.name.clone(),
                container: s.container.clone(),
                qualified_name: s.qualified_name.clone(),
                kind: s.kind.clone(),
                start_line: s.start_line,
                end_line: s.end_line,
                is_module: s.identity_kind == NodeIdentityKind::Module,
                is_type: false,
                is_durable: s.identity_stability == IrIdentityStability::DurableCanonical,
                has_parse_error: s.has_parse_error,
                ast_v2_fp: s.fingerprint.as_ref().map(Fingerprint::as_storage_string),
            })
            .collect(),
    };
    let body = encode_rkyv(&dto)?;
    let mut out = Vec::with_capacity(CPP_IR_CACHE_HEADER_LEN + body.len());
    out.extend_from_slice(CPP_IR_CACHE_MAGIC);
    out.extend_from_slice(&CPP_IR_CACHE_FORMAT_VER.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

#[cfg(any(test, feature = "compact-test-support"))]
fn encode_item_dto(it: &CppTopLevelItem) -> CppItemDto {
    match it {
        CppTopLevelItem::Include(inc) => CppItemDto {
            tag: 0,
            ns_scope: Vec::new(),
            class_chain: Vec::new(),
            name: String::new(),
            container_str: None,
            canonical_key: None,
            str_a: inc.raw_text.clone(),
            flags: u32::from(inc.is_conditional) | ((inc.kind as u32) << 1),
            access: 0,
            start_byte: inc.start_byte as u64,
            end_byte: 0,
            line: inc.line,
            sig: None,
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: Vec::new(),
        },
        CppTopLevelItem::Class(c) => CppItemDto {
            tag: 1,
            ns_scope: c.ns_scope.clone(),
            class_chain: c.owner_class_chain.clone(),
            name: c.name.clone(),
            container_str: c.container_str.clone(),
            canonical_key: Some(c.canonical_key.clone()),
            str_a: String::new(),
            flags: u32::from(c.is_struct)
                | (u32::from(c.is_union) << 1)
                | (u32::from(c.has_body) << 2)
                | (u32::from(c.is_template) << 3)
                | (u32::from(c.is_internal_linkage) << 4)
                | (u32::from(c.is_conditional) << 5)
                | (u32::from(c.has_parse_error) << 6)
                | (u32::from(c.has_unsupported_base) << 7)
                | (u32::from(c.has_friend_decl) << 8)
                | (u32::from(c.has_using_member_decl) << 9),
            access: 0,
            start_byte: c.start_byte as u64,
            end_byte: 0,
            line: c.line,
            sig: None,
            bases: c
                .bases
                .iter()
                .map(|b| CppBaseDto {
                    raw_name: b.raw_name.clone(),
                    access: b.access as u8,
                    is_virtual: b.is_virtual,
                })
                .collect(),
            names_a: c.data_member_names.iter().cloned().collect(),
            names_b: c.nested_type_names.iter().cloned().collect(),
            names_c: c.operator_names.iter().cloned().collect(),
            ty: Vec::new(),
        },
        CppTopLevelItem::TypeAlias(a) => CppItemDto {
            tag: 2,
            ns_scope: a.ns_scope.clone(),
            class_chain: a.owner_class_chain.clone(),
            name: a.name.clone(),
            container_str: None,
            canonical_key: a.canonical_key.clone(),
            str_a: a.target_raw.clone(),
            flags: u32::from(a.is_template)
                | (u32::from(a.is_conditional) << 1)
                | (u32::from(a.has_parse_error) << 2),
            access: 0,
            start_byte: a.start_byte as u64,
            end_byte: 0,
            line: a.line,
            sig: None,
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: Vec::new(),
        },
        CppTopLevelItem::FuncDecl(d) => CppItemDto {
            tag: 3,
            ns_scope: d.ns_scope.clone(),
            class_chain: d.owner_class_chain.clone(),
            name: d.name.clone(),
            container_str: None,
            canonical_key: None,
            str_a: String::new(),
            flags: u32::from(d.is_method)
                | (u32::from(d.is_static) << 1)
                | (u32::from(d.is_inline) << 2)
                | (u32::from(d.is_extern_c) << 3)
                | (u32::from(d.is_virtual) << 4)
                | (u32::from(d.is_override) << 5)
                | (u32::from(d.is_final) << 6)
                | (u32::from(d.is_pure_virtual) << 7)
                | (u32::from(d.is_defaulted) << 8)
                | (u32::from(d.is_deleted) << 9)
                | (u32::from(d.is_template) << 10)
                | (u32::from(d.is_internal_linkage) << 11)
                | (u32::from(d.is_operator_or_special) << 12)
                | (u32::from(d.has_unsupported_attr) << 13)
                | (u32::from(d.is_conditional) << 14)
                | (u32::from(d.has_parse_error) << 15),
            access: d.access as u8,
            start_byte: d.start_byte as u64,
            end_byte: 0,
            line: d.line,
            sig: Some(encode_sig(&d.sig)),
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: Vec::new(),
        },
        CppTopLevelItem::FuncDef(d) => CppItemDto {
            tag: 4,
            ns_scope: d.ns_scope.clone(),
            class_chain: d.owner_class_chain.clone(),
            name: d.name.clone(),
            container_str: None,
            canonical_key: d.canonical_key.clone(),
            str_a: String::new(),
            flags: u32::from(d.is_method)
                | (u32::from(d.is_out_of_class_def) << 1)
                | (u32::from(d.is_static) << 2)
                | (u32::from(d.is_inline) << 3)
                | (u32::from(d.is_extern_c) << 4)
                | (u32::from(d.is_virtual) << 5)
                | (u32::from(d.is_override) << 6)
                | (u32::from(d.is_final) << 7)
                | (u32::from(d.is_template) << 8)
                | (u32::from(d.is_internal_linkage) << 9)
                | (u32::from(d.is_operator_or_special) << 10)
                | (u32::from(d.has_unsupported_attr) << 11)
                | (u32::from(d.is_conditional) << 12)
                | (u32::from(d.has_parse_error) << 13)
                | (u32::from(d.is_duplicate_in_file) << 14),
            access: d.access as u8,
            start_byte: d.start_byte as u64,
            end_byte: d.end_byte as u64,
            line: d.line,
            sig: Some(encode_sig(&d.sig)),
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: Vec::new(),
        },
        CppTopLevelItem::UsingDirective(u) => CppItemDto {
            tag: 5,
            ns_scope: u.enclosing_ns.clone(),
            class_chain: Vec::new(),
            name: String::new(),
            container_str: None,
            canonical_key: None,
            str_a: u.target_ns.clone(),
            flags: u32::from(u.is_conditional),
            access: 0,
            start_byte: u.start_byte as u64,
            end_byte: 0,
            line: 0,
            sig: None,
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: Vec::new(),
        },
        CppTopLevelItem::UsingDecl(u) => CppItemDto {
            tag: 6,
            ns_scope: u.enclosing_ns.clone(),
            class_chain: Vec::new(),
            name: u.local_name.clone(),
            container_str: None,
            canonical_key: None,
            str_a: u.target_qualified.clone(),
            flags: u32::from(u.is_conditional),
            access: 0,
            start_byte: u.start_byte as u64,
            end_byte: 0,
            line: 0,
            sig: None,
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: Vec::new(),
        },
        CppTopLevelItem::NsAlias(a) => CppItemDto {
            tag: 7,
            ns_scope: a.enclosing_ns.clone(),
            class_chain: Vec::new(),
            name: a.alias_name.clone(),
            container_str: None,
            canonical_key: None,
            str_a: a.target_ns.clone(),
            flags: u32::from(a.is_conditional),
            access: 0,
            start_byte: a.start_byte as u64,
            end_byte: 0,
            line: 0,
            sig: None,
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: Vec::new(),
        },
        CppTopLevelItem::NonFuncDecl(v) => CppItemDto {
            tag: 8,
            ns_scope: v.ns_scope.clone(),
            class_chain: Vec::new(),
            name: v.name.clone(),
            container_str: None,
            canonical_key: None,
            str_a: String::new(),
            flags: u32::from(v.is_conditional),
            access: 0,
            start_byte: v.start_byte as u64,
            end_byte: 0,
            line: 0,
            sig: None,
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: encode_type_vec(&v.var_type),
        },
        CppTopLevelItem::InlineNamespace { ns_scope, start_byte } => CppItemDto {
            tag: 9,
            ns_scope: ns_scope.clone(),
            class_chain: Vec::new(),
            name: String::new(),
            container_str: None,
            canonical_key: None,
            str_a: String::new(),
            flags: 0,
            access: 0,
            start_byte: *start_byte as u64,
            end_byte: 0,
            line: 0,
            sig: None,
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: Vec::new(),
        },
        CppTopLevelItem::UnsupportedPreprocOrStmt { start_byte, kind } => CppItemDto {
            tag: 10,
            ns_scope: Vec::new(),
            class_chain: Vec::new(),
            name: String::new(),
            container_str: None,
            canonical_key: None,
            str_a: kind.clone(),
            flags: 0,
            access: 0,
            start_byte: *start_byte as u64,
            end_byte: 0,
            line: 0,
            sig: None,
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: Vec::new(),
        },
        CppTopLevelItem::NamespaceDecl {
            ns_scope,
            name,
            start_byte,
            is_conditional,
        } => CppItemDto {
            tag: 11,
            ns_scope: ns_scope.clone(),
            class_chain: Vec::new(),
            name: name.clone(),
            container_str: None,
            canonical_key: None,
            str_a: String::new(),
            flags: u32::from(*is_conditional),
            access: 0,
            start_byte: *start_byte as u64,
            end_byte: 0,
            line: 0,
            sig: None,
            bases: Vec::new(),
            names_a: Vec::new(),
            names_b: Vec::new(),
            names_c: Vec::new(),
            ty: Vec::new(),
        },
    }
}

fn decode_access(v: u8) -> Result<CppAccess, IrCacheError> {
    match v {
        0 => Ok(CppAccess::Public),
        1 => Ok(CppAccess::Protected),
        2 => Ok(CppAccess::Private),
        _ => Err(IrCacheError::Codec(format!("invalid CppAccess {v}"))),
    }
}

fn decode_item_dto(d: CppItemDto) -> Result<CppTopLevelItem, IrCacheError> {
    match d.tag {
        0 => Ok(CppTopLevelItem::Include(CppIncludeSite {
            kind: match (d.flags >> 1) & 3 {
                0 => CppIncludeKind::Quoted,
                1 => CppIncludeKind::Angle,
                2 => CppIncludeKind::Unsupported,
                other => return Err(IrCacheError::Codec(format!("invalid include kind {other}"))),
            },
            raw_text: d.str_a,
            line: d.line,
            start_byte: d.start_byte as usize,
            is_conditional: (d.flags & 1) != 0,
        })),
        1 => {
            let mut bases = Vec::with_capacity(d.bases.len());
            for b in d.bases {
                bases.push(CppBaseSpec {
                    raw_name: b.raw_name,
                    access: decode_access(b.access)?,
                    is_virtual: b.is_virtual,
                });
            }
            Ok(CppTopLevelItem::Class(CppClassInfo {
                ns_scope: d.ns_scope,
                owner_class_chain: d.class_chain,
                name: d.name,
                container_str: d.container_str,
                canonical_key: d.canonical_key.unwrap_or_default(),
                is_struct: (d.flags & 1) != 0,
                is_union: (d.flags & (1 << 1)) != 0,
                has_body: (d.flags & (1 << 2)) != 0,
                is_template: (d.flags & (1 << 3)) != 0,
                is_internal_linkage: (d.flags & (1 << 4)) != 0,
                is_conditional: (d.flags & (1 << 5)) != 0,
                has_parse_error: (d.flags & (1 << 6)) != 0,
                has_unsupported_base: (d.flags & (1 << 7)) != 0,
                has_friend_decl: (d.flags & (1 << 8)) != 0,
                has_using_member_decl: (d.flags & (1 << 9)) != 0,
                start_byte: d.start_byte as usize,
                line: d.line,
                bases,
                data_member_names: d.names_a.into_iter().collect(),
                nested_type_names: d.names_b.into_iter().collect(),
                operator_names: d.names_c.into_iter().collect(),
            }))
        }
        2 => Ok(CppTopLevelItem::TypeAlias(CppTypeAliasInfo {
            ns_scope: d.ns_scope,
            owner_class_chain: d.class_chain,
            name: d.name,
            canonical_key: d.canonical_key,
            target_raw: d.str_a,
            is_template: (d.flags & 1) != 0,
            is_conditional: (d.flags & (1 << 1)) != 0,
            has_parse_error: (d.flags & (1 << 2)) != 0,
            start_byte: d.start_byte as usize,
            line: d.line,
        })),
        3 => Ok(CppTopLevelItem::FuncDecl(CppFuncDeclInfo {
            ns_scope: d.ns_scope,
            owner_class_chain: d.class_chain,
            name: d.name,
            is_method: (d.flags & 1) != 0,
            is_static: (d.flags & (1 << 1)) != 0,
            is_inline: (d.flags & (1 << 2)) != 0,
            is_extern_c: (d.flags & (1 << 3)) != 0,
            is_virtual: (d.flags & (1 << 4)) != 0,
            is_override: (d.flags & (1 << 5)) != 0,
            is_final: (d.flags & (1 << 6)) != 0,
            is_pure_virtual: (d.flags & (1 << 7)) != 0,
            is_defaulted: (d.flags & (1 << 8)) != 0,
            is_deleted: (d.flags & (1 << 9)) != 0,
            is_template: (d.flags & (1 << 10)) != 0,
            is_internal_linkage: (d.flags & (1 << 11)) != 0,
            is_operator_or_special: (d.flags & (1 << 12)) != 0,
            has_unsupported_attr: (d.flags & (1 << 13)) != 0,
            is_conditional: (d.flags & (1 << 14)) != 0,
            has_parse_error: (d.flags & (1 << 15)) != 0,
            access: decode_access(d.access)?,
            sig: decode_sig(
                d.sig
                    .ok_or_else(|| IrCacheError::Codec("missing FuncDecl sig".to_string()))?,
            )?,
            start_byte: d.start_byte as usize,
            line: d.line,
        })),
        4 => Ok(CppTopLevelItem::FuncDef(CppFuncDefInfo {
            ns_scope: d.ns_scope,
            owner_class_chain: d.class_chain,
            name: d.name,
            canonical_key: d.canonical_key,
            is_method: (d.flags & 1) != 0,
            is_out_of_class_def: (d.flags & (1 << 1)) != 0,
            is_static: (d.flags & (1 << 2)) != 0,
            is_inline: (d.flags & (1 << 3)) != 0,
            is_extern_c: (d.flags & (1 << 4)) != 0,
            is_virtual: (d.flags & (1 << 5)) != 0,
            is_override: (d.flags & (1 << 6)) != 0,
            is_final: (d.flags & (1 << 7)) != 0,
            is_template: (d.flags & (1 << 8)) != 0,
            is_internal_linkage: (d.flags & (1 << 9)) != 0,
            is_operator_or_special: (d.flags & (1 << 10)) != 0,
            has_unsupported_attr: (d.flags & (1 << 11)) != 0,
            is_conditional: (d.flags & (1 << 12)) != 0,
            has_parse_error: (d.flags & (1 << 13)) != 0,
            is_duplicate_in_file: (d.flags & (1 << 14)) != 0,
            access: decode_access(d.access)?,
            sig: decode_sig(
                d.sig
                    .ok_or_else(|| IrCacheError::Codec("missing FuncDef sig".to_string()))?,
            )?,
            start_byte: d.start_byte as usize,
            end_byte: d.end_byte as usize,
            line: d.line,
        })),
        5 => Ok(CppTopLevelItem::UsingDirective(CppUsingDirectiveInfo {
            enclosing_ns: d.ns_scope,
            target_ns: d.str_a,
            start_byte: d.start_byte as usize,
            is_conditional: (d.flags & 1) != 0,
        })),
        6 => Ok(CppTopLevelItem::UsingDecl(CppUsingDeclInfo {
            enclosing_ns: d.ns_scope,
            target_qualified: d.str_a,
            local_name: d.name,
            start_byte: d.start_byte as usize,
            is_conditional: (d.flags & 1) != 0,
        })),
        7 => Ok(CppTopLevelItem::NsAlias(CppNsAliasInfo {
            enclosing_ns: d.ns_scope,
            alias_name: d.name,
            target_ns: d.str_a,
            start_byte: d.start_byte as usize,
            is_conditional: (d.flags & 1) != 0,
        })),
        8 => Ok(CppTopLevelItem::NonFuncDecl(CppNonFuncDeclInfo {
            ns_scope: d.ns_scope,
            name: d.name,
            var_type: decode_type_vec(&d.ty)?,
            start_byte: d.start_byte as usize,
            is_conditional: (d.flags & 1) != 0,
        })),
        9 => Ok(CppTopLevelItem::InlineNamespace {
            ns_scope: d.ns_scope,
            start_byte: d.start_byte as usize,
        }),
        10 => Ok(CppTopLevelItem::UnsupportedPreprocOrStmt {
            start_byte: d.start_byte as usize,
            kind: d.str_a,
        }),
        11 => Ok(CppTopLevelItem::NamespaceDecl {
            ns_scope: d.ns_scope,
            name: d.name,
            start_byte: d.start_byte as usize,
            is_conditional: (d.flags & 1) != 0,
        }),
        _ => Err(IrCacheError::Codec(format!("invalid CppItemDto tag {}", d.tag))),
    }
}
#[cfg(any(test, feature = "compact-test-support"))]

fn decode_cpp_parsed_v1(
    bytes: &[u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
) -> Result<CppFileExtraction, IrCacheError> {
    if bytes.len() > max_blob_bytes {
        return Err(IrCacheError::CapExceeded("CPPIRV parsed blob exceeds max_blob_bytes".to_string()));
    }
    *decoded_acc = decoded_acc.saturating_add(bytes.len());
    if *decoded_acc > max_total_bytes {
        return Err(IrCacheError::CapExceeded("CPPIRV total bytes exceed max_total_bytes".to_string()));
    }
    let (ver, body) = inspect_cpp_header(bytes)?;
    if ver != CPP_IR_CACHE_FORMAT_VER {
        return Err(IrCacheError::IncompatiblePartition(format!(
            "CPPIRV parsed version {ver} != {CPP_IR_CACHE_FORMAT_VER}"
        )));
    }
    cpp_extraction_from_dto(decode_rkyv::<CppFileExtractDto>(body)?)
}

fn cpp_extraction_from_dto(dto: CppFileExtractDto) -> Result<CppFileExtraction, IrCacheError> {
    let parse_status = match dto.parse_status {
        0 => CppParseStatus::Ok,
        1 => CppParseStatus::PartialError,
        2 => CppParseStatus::Error,
        3 => CppParseStatus::Unavailable,
        v => return Err(IrCacheError::Codec(format!("invalid parse_status {v}"))),
    };
    let mut includes = Vec::with_capacity(dto.includes.len());
    for i in dto.includes {
        includes.push(CppIncludeSite {
            kind: match i.kind {
                0 => CppIncludeKind::Quoted,
                1 => CppIncludeKind::Angle,
                2 => CppIncludeKind::Unsupported,
                v => return Err(IrCacheError::Codec(format!("invalid include kind {v}"))),
            },
            raw_text: i.raw_text,
            line: i.line,
            start_byte: i.start_byte as usize,
            is_conditional: i.is_conditional,
        });
    }
    let mut items = Vec::with_capacity(dto.items.len());
    for it in dto.items {
        items.push(decode_item_dto(it)?);
    }
    let mut calls = Vec::with_capacity(dto.calls.len());
    for c in dto.calls {
        let mut args = Vec::with_capacity(c.args.len());
        for a in c.args {
            args.push(match a.tag {
                0 => CppCallArg::ScalarLiteral(decode_scalar(a.scalar)?),
                1 => CppCallArg::ScalarIdent {
                    name: a.name,
                    ty: decode_type_vec(&a.ty)?,
                },
                2 => CppCallArg::NonScalarIdent {
                    name: a.name,
                    ty: decode_type_vec(&a.ty)?,
                },
                3 => CppCallArg::Unsupported,
                v => return Err(IrCacheError::Codec(format!("invalid call arg tag {v}"))),
            });
        }
        calls.push(CppCallSite {
            enclosing_func_ck: c.enclosing_func_ck,
            enclosing_ns: c.enclosing_ns,
            enclosing_class_chain: c.enclosing_class_chain,
            enclosing_is_const_method: (c.flags & 1) != 0,
            enclosing_is_static_method: (c.flags & (1 << 1)) != 0,
            enclosing_is_internal_linkage: (c.flags & (1 << 2)) != 0,
            enclosing_has_parse_error: (c.flags & (1 << 3)) != 0,
            enclosing_is_conditional: (c.flags & (1 << 4)) != 0,
            is_global_qualified: (c.flags & (1 << 5)) != 0,
            shadowed_by_local: (c.flags & (1 << 6)) != 0,
            shadowed_by_param: (c.flags & (1 << 7)) != 0,
            shadowed_as_non_func_local: (c.flags & (1 << 8)) != 0,
            in_conditional: (c.flags & (1 << 9)) != 0,
            has_parse_error: (c.flags & (1 << 10)) != 0,
            kind: match c.kind {
                0 => CppCallKind::UnqualifiedIdent,
                1 => CppCallKind::QualifiedIdent,
                2 => CppCallKind::ThisArrowMember,
                3 => CppCallKind::FieldMember,
                4 => CppCallKind::UnsupportedCallee,
                v => return Err(IrCacheError::Codec(format!("invalid CppCallKind {v}"))),
            },
            raw_callee: c.raw_callee,
            scope_segments: c.scope_segments,
            callee_name: c.callee_name,
            args,
            enclosing_call_targets: c.enclosing_call_targets,
            line: c.line,
            start_byte: c.start_byte as usize,
        });
    }
    let mut symbols = Vec::with_capacity(dto.symbols.len());
    for s in dto.symbols {
        let key = SymbolKey::from_canonical_string(&s.canonical_key)
            .ok_or_else(|| IrCacheError::Codec(format!("invalid SymbolKey {}", s.canonical_key)))?;
        let fingerprint = s.ast_v2_fp.as_deref().map(|raw| {
            if let Some(m) = Fingerprint::parse_ast_v2(raw) {
                if let Ok(bytes) = hex::decode(&m.hash_hex) {
                    if bytes.len() == 16 {
                        let mut arr = [0u8; 16];
                        arr.copy_from_slice(&bytes);
                        return Fingerprint::AstV2 {
                            lang: m.lang,
                            normalizer_ver: m.normalizer_ver,
                            grammar_epoch: m.grammar_epoch,
                            blake3_128: arr,
                        };
                    }
                }
            }
            Fingerprint::LegacyV1(raw.to_string())
        });
        symbols.push(CppSymbol {
            key,
            name: s.name,
            container: s.container,
            qualified_name: s.qualified_name,
            kind: s.kind,
            start_line: s.start_line,
            end_line: s.end_line,
            identity_kind: if s.is_module {
                NodeIdentityKind::Module
            } else {
                NodeIdentityKind::Symbol
            },
            identity_stability: if s.is_durable {
                IrIdentityStability::DurableCanonical
            } else {
                IrIdentityStability::SnapshotOrdinalOnly
            },
            has_parse_error: s.has_parse_error,
            fingerprint,
        });
    }

    Ok(CppFileExtraction {
        rel_path: dto.rel_path,
        module_name: dto.module_name,
        admission_rule_ver: dto.admission_rule_ver,
        is_admitted: dto.is_admitted,
        is_header: dto.is_header,
        content_blake3: dto.content_blake3,
        body_fp: dto.body_fp,
        provider_fp: dto.provider_fp,
        resolution_fp: dto.resolution_fp,
        parse_status,
        parse_error_count: dto.parse_error_count,
        has_parse_errors: dto.has_parse_errors,
        canonical_guard_macro: dto.canonical_guard_macro,
        has_pragma_once: dto.has_pragma_once,
        has_unsupported_preproc: dto.has_unsupported_preproc,
        defined_macros: dto.defined_macros.into_iter().collect(),
        undefd_macros: dto.undefd_macros.into_iter().collect(),
        referenced_idents: dto.referenced_idents.into_iter().collect(),
        conditional_idents: dto.conditional_idents.into_iter().collect(),
        includes,
        items,
        calls,
        symbols,
    })
}

#[cfg(any(test, feature = "compact-test-support"))]
fn encode_cpp_resolved_v1(
    res: &PerFileResolution<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>, impl DependencyKeyRows>,
    known_rejected_headers: &BTreeSet<String>,
) -> Result<Vec<u8>, IrCacheError> {
    let summary = res
        .file_summary
        .as_ref()
        .ok_or_else(|| IrCacheError::Integrity("missing FileIrSummary".to_string()))?;
    let dto = CppResolvedDto {
        nodes: res.nodes.clone(),
        edges: res
            .edges
            .as_ref()
            .iter()
            .map(|e| CppEdgeDto {
                src: e.src.clone(),
                dst: e.dst.clone(),
                relation: match e.fields().relation {
                    RelationKind::Calls => 0,
                    RelationKind::ImportsFrom => 1,
                    RelationKind::Inherits => 2,
                    _ => 255,
                },
                confidence: e.fields().confidence as u8,
                prov_kind: match e.fields().kind {
                    EdgeProvenanceKind::RelativeImportModule => 0,
                    EdgeProvenanceKind::LexicalDirectCall => 1,
                    EdgeProvenanceKind::ImportedDirectCall => 2,
                    EdgeProvenanceKind::ModuleQualifiedCall => 3,
                    EdgeProvenanceKind::SelfDirectMethodCall => 4,
                    EdgeProvenanceKind::ExplicitClassBase => 5,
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
                    UnresolvedRefReason::DynamicReceiver => (10, String::new(), Vec::new()),
                    _ => (11, String::new(), Vec::new()),
                };
                CppUnresDto {
                    file: u.file.clone(),
                    enclosing_symbol: u.enclosing_symbol.clone(),
                    line: u.line,
                    kind: match u.kind {
                        UnresolvedRefKind::Import => 0,
                        UnresolvedRefKind::Call => 1,
                        UnresolvedRefKind::Inheritance => 2,
                        UnresolvedRefKind::Reference => 3,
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
    let body = encode_rkyv(&dto)?;
    let mut out = Vec::with_capacity(CPP_IR_CACHE_HEADER_LEN + body.len());
    out.extend_from_slice(CPP_IR_CACHE_MAGIC);
    out.extend_from_slice(&CPP_IR_CACHE_FORMAT_VER.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}
#[cfg(any(test, feature = "compact-test-support"))]

fn decode_cpp_resolved_v1(
    bytes: &[u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
) -> Result<(PerFileResolution, Vec<String>), IrCacheError> {
    if bytes.len() > max_blob_bytes {
        return Err(IrCacheError::CapExceeded(
            "CPPIRV resolved blob exceeds max_blob_bytes".to_string(),
        ));
    }
    *decoded_acc = decoded_acc.saturating_add(bytes.len());
    if *decoded_acc > max_total_bytes {
        return Err(IrCacheError::CapExceeded(
            "CPPIRV total bytes exceed max_total_bytes".to_string(),
        ));
    }
    let (ver, body) = inspect_cpp_header(bytes)?;
    if ver != CPP_IR_CACHE_FORMAT_VER {
        return Err(IrCacheError::IncompatiblePartition(format!(
            "CPPIRV resolved version {ver} != {CPP_IR_CACHE_FORMAT_VER}"
        )));
    }
    cpp_resolution_from_dto(decode_rkyv::<CppResolvedDto>(body)?)
}

fn cpp_resolution_from_dto(dto: CppResolvedDto) -> Result<(PerFileResolution, Vec<String>), IrCacheError> {
    let mut nodes = dto.nodes;
    // The historical decoder ignores this compatibility flag.
    for node in &mut nodes {
        node.is_type = false;
    }

    let mut edges = Vec::with_capacity(dto.edges.len());
    for e in dto.edges {
        let relation = match e.relation {
            0 => RelationKind::Calls,
            1 => RelationKind::ImportsFrom,
            2 => RelationKind::Inherits,
            v => return Err(IrCacheError::Codec(format!("invalid relation {v}"))),
        };
        let prov_kind = match e.prov_kind {
            0 => EdgeProvenanceKind::RelativeImportModule,
            1 => EdgeProvenanceKind::LexicalDirectCall,
            2 => EdgeProvenanceKind::ImportedDirectCall,
            3 => EdgeProvenanceKind::ModuleQualifiedCall,
            4 => EdgeProvenanceKind::SelfDirectMethodCall,
            5 => EdgeProvenanceKind::ExplicitClassBase,
            v => return Err(IrCacheError::Codec(format!("invalid prov_kind {v}"))),
        };
        let confidence = match e.confidence {
            0 => Confidence::Extracted,
            1 => Confidence::Inferred,
            v => return Err(IrCacheError::Codec(format!("invalid confidence {v}"))),
        };
        edges.push(PartitionEdge::new(
            e.src, e.dst, relation, prov_kind, e.site_file, e.site_line, e.evidence,
        ).with_confidence(confidence));
    }

    let mut unresolved = Vec::with_capacity(dto.unresolved.len());
    for u in dto.unresolved {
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
            10 => UnresolvedRefReason::DynamicReceiver,
            _ => UnresolvedRefReason::UnrepresentableSymbolName,
        };
        let kind = match u.kind {
            0 => UnresolvedRefKind::Import,
            1 => UnresolvedRefKind::Call,
            2 => UnresolvedRefKind::Inheritance,
            3 => UnresolvedRefKind::Reference,
            v => return Err(IrCacheError::Codec(format!("invalid UnresolvedRefKind {v}"))),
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
            language: "cpp".to_string(),
            analysis_tier: 1,
            parse_status: dto.parse_status.clone(),
            symbol_resolution: if matches!(dto.parse_status.as_str(), "failed" | "unavailable") {
                "unavailable".to_string()
            } else {
                "ast_v2_local".to_string()
            },
            call_graph: if matches!(dto.parse_status.as_str(), "failed" | "unavailable") {
                "unavailable".to_string()
            } else {
                "cpp_ast_v2_cross_file".to_string()
            },
            unresolved_references: unresolved_count,
        },
    };
    Ok((
        PerFileResolution {
            file_summary: Some(summary),
            nodes,
            edges,
            unresolved,
            deps: dto.module_deps.into_iter().collect(),
            waiters: dto.waiters.into_iter().collect(),
        },
        dto.known_rejected_headers,
    ))
}

#[cfg(test)]
mod d2_codec_tests {
    use super::*;

    #[test]
    fn p2d_def010_cpp_cap_exceeded_classification() {
        let mut srcs = BTreeMap::new();
        srcs.insert(
            "src/a.cpp".to_string(),
            b"int foo() { return 1; }\nint main() { return foo(); }\n".to_vec(),
        );
        let cb = CppGraphBuilder::build_from_sources(&srcs);
        let entries = cb.export_cache_entries().unwrap();
        let entry = &entries[0];

        let mut cap_acc = 0usize;
        assert!(matches!(
            decode_cpp_parsed_v1(
                &entry.parsed_payload,
                entry.parsed_payload.len() - 1,
                usize::MAX,
                &mut cap_acc,
            ),
            Err(IrCacheError::CapExceeded(_))
        ));
        let mut cap_acc2 = 0usize;
        assert!(matches!(
            decode_cpp_parsed_v1(
                &entry.parsed_payload,
                usize::MAX,
                entry.parsed_payload.len() - 1,
                &mut cap_acc2,
            ),
            Err(IrCacheError::CapExceeded(_))
        ));
        let mut cap_acc3 = 0usize;
        assert!(matches!(
            decode_cpp_resolved_v1(
                &entry.resolved_payload,
                entry.resolved_payload.len() - 1,
                usize::MAX,
                &mut cap_acc3,
            ),
            Err(IrCacheError::CapExceeded(_))
        ));
        let mut cap_acc4 = 0usize;
        assert!(matches!(
            decode_cpp_resolved_v1(
                &entry.resolved_payload,
                usize::MAX,
                entry.resolved_payload.len() - 1,
                &mut cap_acc4,
            ),
            Err(IrCacheError::CapExceeded(_))
        ));
    }
}

mod compact_driver {
    use super::*;
    use crate::compact_ir::CompactGraphSink;
    use crate::cpp_lang::extract_cpp_file_with_syntax;
    use crate::export_index::{FileExportSummaries, SummaryCapacity};
    use crate::ir_cache::CacheRowVisitor;
    use crate::partition_driver::{
        add_work, admit_partition_index, admit_working_set, compact_error, declaration_file, mul_work,
        DependencySink, LanguagePartitionDriver, ResolverOutputAdmission, RustBatchScratch,
        SourceBatch, SourceBatches,
    };
    use crate::publish::PublishError;
    use crate::resource::{AdmissionGuard, BudgetedVec, CapacityClass};
    use crate::workspace_ir::PartitionKind;
    use std::mem::size_of;
    use tree_sitter::Parser;

    #[derive(Default)]
    pub(crate) struct CppPartitionDriver {
        parser: Option<Parser>,
        exports: FileExportSummaries<CppFileExtraction>,
        ordinals: FileExportSummaries<OrdinalKeys>,
    }

    fn tree_row<K, V>() -> usize {
        12 * (size_of::<(K, V)>() + size_of::<usize>()) + 128
    }

    fn name_row() -> usize { tree_row::<String, ()>() }

    fn names(bytes: &mut SummaryCapacity, names: &BTreeSet<String>) -> Result<(), ResourceBudgetError> {
        for name in names {
            bytes.add(name_row())?;
            bytes.text(name)?;
        }
        Ok(())
    }

    fn type_bytes(bytes: &mut SummaryCapacity, ty: &CppType) -> Result<(), ResourceBudgetError> {
        match ty {
            CppType::Pointer { pointee: inner, .. }
            | CppType::LValueRef { target: inner } | CppType::RValueRef { target: inner } => {
                bytes.add(size_of::<CppType>())?;
                type_bytes(bytes, inner)
            }
            CppType::Named { raw_qualified, .. } => bytes.text(raw_qualified),
            _ => Ok(()),
        }
    }

    fn signature_bytes(bytes: &mut SummaryCapacity, sig: &CppSigStatus) -> Result<(), ResourceBudgetError> {
        match sig {
            CppSigStatus::Supported { return_type, params, ref_qualifier, .. } => {
                bytes.texts(ref_qualifier)?;
                bytes.rows(params)?;
                type_bytes(bytes, return_type)?;
                for param in params {
                    type_bytes(bytes, param)?;
                }
            }
            CppSigStatus::Unsupported { reason, ref_qualifier, .. } => {
                bytes.text(reason)?;
                bytes.texts(ref_qualifier)?;
            }
        }
        Ok(())
    }

    fn item_bytes(bytes: &mut SummaryCapacity, item: &CppTopLevelItem) -> Result<(), ResourceBudgetError> {
        match item {
            CppTopLevelItem::Include(inc) => bytes.text(&inc.raw_text),
            CppTopLevelItem::Class(ci) => {
                bytes.strings(&ci.ns_scope)?;
                bytes.strings(&ci.owner_class_chain)?;
                bytes.texts([&ci.name, &ci.canonical_key])?;
                bytes.texts(&ci.container_str)?;
                bytes.rows(&ci.bases)?;
                bytes.texts(ci.bases.iter().map(|base| &base.raw_name))?;
                names(bytes, &ci.data_member_names)?;
                names(bytes, &ci.nested_type_names)?;
                names(bytes, &ci.operator_names)
            }
            CppTopLevelItem::TypeAlias(alias) => {
                bytes.strings(&alias.ns_scope)?;
                bytes.strings(&alias.owner_class_chain)?;
                bytes.texts([&alias.name, &alias.target_raw])?;
                bytes.texts(&alias.canonical_key)
            }
            CppTopLevelItem::FuncDecl(decl) => {
                bytes.strings(&decl.ns_scope)?;
                bytes.strings(&decl.owner_class_chain)?;
                bytes.text(&decl.name)?;
                signature_bytes(bytes, &decl.sig)
            }
            CppTopLevelItem::FuncDef(def) => {
                bytes.strings(&def.ns_scope)?;
                bytes.strings(&def.owner_class_chain)?;
                bytes.text(&def.name)?;
                bytes.texts(&def.canonical_key)?;
                signature_bytes(bytes, &def.sig)
            }
            CppTopLevelItem::UsingDirective(using) => {
                bytes.strings(&using.enclosing_ns)?;
                bytes.text(&using.target_ns)
            }
            CppTopLevelItem::UsingDecl(using) => {
                bytes.strings(&using.enclosing_ns)?;
                bytes.texts([&using.target_qualified, &using.local_name])
            }
            CppTopLevelItem::NsAlias(alias) => {
                bytes.strings(&alias.enclosing_ns)?;
                bytes.texts([&alias.alias_name, &alias.target_ns])
            }
            CppTopLevelItem::NonFuncDecl(decl) => {
                bytes.strings(&decl.ns_scope)?;
                bytes.text(&decl.name)?;
                type_bytes(bytes, &decl.var_type)
            }
            CppTopLevelItem::NamespaceDecl { ns_scope, name, .. } => {
                bytes.strings(ns_scope)?;
                bytes.text(name)
            }
            CppTopLevelItem::InlineNamespace { ns_scope, .. } => bytes.strings(ns_scope),
            CppTopLevelItem::UnsupportedPreprocOrStmt { kind, .. } => bytes.text(kind),
        }
    }

    fn export_capacity(ext: &CppFileExtraction) -> Result<SummaryCapacity, ResourceBudgetError> {
        let mut bytes = SummaryCapacity::default();
        bytes.texts([&ext.rel_path, &ext.module_name, &ext.content_blake3,
            &ext.body_fp, &ext.provider_fp, &ext.resolution_fp])?;
        bytes.texts(&ext.canonical_guard_macro)?;
        names(&mut bytes, &ext.defined_macros)?;
        names(&mut bytes, &ext.undefd_macros)?;
        names(&mut bytes, &ext.referenced_idents)?;
        names(&mut bytes, &ext.conditional_idents)?;
        bytes.rows(&ext.includes)?;
        bytes.texts(ext.includes.iter().map(|include| &include.raw_text))?;
        bytes.rows(&ext.items)?;
        for item in &ext.items {
            item_bytes(&mut bytes, item)?;
        }
        Ok(bytes)
    }

    pub(super) struct OrdinalKeys {
        keys: BudgetedVec<String>,
        _text: AdmissionGuard,
    }

    impl OrdinalKeys {
        pub(super) fn contains(&self, key: &str) -> bool {
            self.keys.as_slice().binary_search_by(|candidate| candidate.as_str().cmp(key)).is_ok()
        }
    }

    fn ordinal_keys(
        ext: &CppFileExtraction, gov: &mut ResourceGovernor,
    ) -> Result<OrdinalKeys, ResourceBudgetError> {
        const PHASE: &str = "compact-builder";
        const TEXT: &str = "cpp-ordinal-text";
        let mut keys = gov.budgeted_vec::<String>(CapacityClass::PersistentGraph, PHASE, "cpp-ordinal-keys")?;
        let mut text = admit_partition_index(gov, TEXT, &[])?;
        for symbol in ext.symbols.iter().filter(|symbol|
            symbol.identity_stability != IrIdentityStability::DurableCanonical)
        {
            let first = ext.symbols.iter().find(|other| other.key == symbol.key);
            if first.is_some_and(|first| first.identity_stability == IrIdentityStability::DurableCanonical) {
                continue;
            }
            let parts = symbol.key.canonical_parts();
            let Err(index) = keys.as_slice().binary_search_by(|key| {
                key.bytes().cmp(parts.iter().flat_map(|part| part.bytes()))
            }) else {
                continue;
            };
            let len = parts.iter().try_fold(0usize, |len, part| add_work(len, part.len(), TEXT))?;
            let reservation = admit_partition_index(gov, TEXT, &[(1, len)])?;
            let mut bytes = crate::resource::allocate_admitted_vec(len, PHASE, TEXT)?;
            for part in parts {
                bytes.extend_from_slice(part.as_bytes());
            }
            let key = String::from_utf8(bytes).expect("copied UTF-8 ordinal key");
            keys.try_insert(index, key)?;
            text.absorb(reservation);
        }
        Ok(OrdinalKeys { keys, _text: text })
    }

    fn model_capacity(
        exports: &dyn SummaryLookup<CppFileExtraction>, exact_providers: bool,
    ) -> Result<SummaryCapacity, ResourceBudgetError> {
        let mut bytes = SummaryCapacity::default();
        for (path, ext) in exports.iter_items() {
            if ext.is_header {
                bytes.add(name_row())?;
                bytes.text(path)?;
                continue;
            }
            if exact_providers {
                continue;
            }
            for item in &ext.items {
                let CppTopLevelItem::FuncDef(def) = item else { continue };
                // A provider entry borrows its declaration; the index owns scope/name keys.
                bytes.add(tree_row::<(Vec<String>, Vec<String>, String), Vec<ProviderDefEntry<'_>>>())?;
                bytes.add(tree_row::<String, usize>())?;
                bytes.add(4 * size_of::<ProviderDefEntry<'_>>())?;
                bytes.strings(&def.ns_scope)?;
                bytes.strings(&def.owner_class_chain)?;
                bytes.add(2 * def.name.capacity())?;
            }
        }
        Ok(bytes)
    }

    pub(super) fn query_cohorts<'a>(
        free: &CppDefinitions<'a>, member: &CppDefinitions<'a>, governor: Option<&ResourceGovernor>,
    ) -> Result<CppProviderRows<(&'a str, usize)>, ResourceBudgetError> {
        let entries = free.rows.iter().chain(&member.rows).map(|(_, entry)| entry);
        let count = add_work(free.rows.len(), member.rows.len(), "cpp-provider-query-order")?;
        let mut order = CppProviderRows::new(count, governor, "cpp-provider-query-order")?;
        order.rows.extend(entries);
        order.rows.sort_unstable_by(|left, right| left.def.name.cmp(&right.def.name));
        let groups = order.rows.chunk_by(|left, right| left.def.name == right.def.name);
        let mut cohorts = CppProviderRows::new(groups.clone().count(), governor, "cpp-provider-query-cohorts")?;
        for group in groups {
            let mut size = SummaryCapacity::default();
            for entry in group {
                // Borrowed candidates, copied diagnostic keys and dependency paths.
                size.add(4 * size_of::<ProviderDefEntry<'_>>() + name_row() + 2 * size_of::<String>())?;
                size.add(entry.file.len())?;
                size.texts(&entry.def.canonical_key)?;
            }
            cohorts.rows.push((group[0].def.name.as_str(), size.bytes()));
        }
        Ok(cohorts)
    }

    pub(super) fn admit_tu(
        root: &str, exports: &dyn SummaryLookup<CppFileExtraction>,
        headers: &BTreeSet<String>, rejected: &BTreeSet<String>, gov: &mut ResourceGovernor,
    ) -> Result<AdmissionGuard, ResourceBudgetError> {
        const RESOURCE: &str = "cpp-tu-working";
        let mut reservation = admit_working_set(gov, RESOURCE, &[])?;
        let mut queued = gov.budgeted_vec(
            CapacityClass::TransientWorking, "compact-builder", "cpp-tu-reachability-seen",
        )?;
        let mut pending = gov.budgeted_vec(
            CapacityClass::TransientWorking, "compact-builder", "cpp-tu-reachability-frontier",
        )?;
        queued.try_push(root)?;
        pending.try_push(root)?;
        while let Some(file) = pending.pop() {
            let Some(ext) = exports.get(file) else { continue };
            let mut size = SummaryCapacity::default();
            // Root, closure order/references, recursion and visited state each own paths.
            size.add(6 * name_row())?;
            size.add(6 * file.len())?;
            if let Some(guard) = &ext.canonical_guard_macro {
                // Closure owns the guard map's key and one member row per reached file.
                size.add(tree_row::<String, Vec<String>>() + 4 * size_of::<String>())?;
                size.text(guard)?;
                size.add(file.len())?;
            }
            names(&mut size, &ext.defined_macros)?;
            names(&mut size, &ext.undefd_macros)?;
            names(&mut size, &ext.conditional_idents)?;
            for item in &ext.items {
                // Ordered rows, live candidate references, and a possible owned diagnostic key.
                size.add(4 * (size_of::<OrderedTuItem<'_>>() + size_of::<&CppTopLevelItem>()))?;
                match item {
                    CppTopLevelItem::Class(ci) => {
                        size.text(&ci.canonical_key)?;
                        size.strings(&ci.ns_scope)?;
                    }
                    CppTopLevelItem::FuncDef(def) => {
                        size.texts(&def.canonical_key)?;
                        size.strings(&def.ns_scope)?;
                        size.strings(&def.owner_class_chain)?;
                        signature_bytes(&mut size, &def.sig)?;
                    }
                    CppTopLevelItem::FuncDecl(decl) => {
                        size.strings(&decl.ns_scope)?;
                        size.strings(&decl.owner_class_chain)?;
                        signature_bytes(&mut size, &decl.sig)?;
                    }
                    _ => {}
                }
            }
            reservation.absorb(admit_working_set(gov, RESOURCE, &[(1, size.bytes())])?);
            for inc in &ext.includes {
                let fname = inc.raw_text.rsplit(['/', '\\']).next().unwrap_or(&inc.raw_text);
                let mut size = SummaryCapacity::default();
                size.add(name_row() + size_of::<PartitionEdge>() + size_of::<UnresolvedReference>())?;
                size.add(file.len())?;
                size.text(&inc.raw_text)?;
                if inc.kind == CppIncludeKind::Quoted {
                    // The relative normalizer keeps normalized source and include
                    // strings, the joined result and one growable slice of path parts.
                    let path_bytes = add_work(file.len(), inc.raw_text.len(), RESOURCE)?;
                    size.add(mul_work(4, path_bytes, RESOURCE)?)?;
                    let separators = file.bytes().chain(inc.raw_text.bytes())
                        .filter(|&byte| matches!(byte, b'/' | b'\\')).count();
                    let components = add_work(separators, 2, RESOURCE)?.max(4);
                    size.add(mul_work(components, 4 * size_of::<&str>(), RESOURCE)?)?;
                    for path in headers.iter().chain(rejected).filter(|path|
                        path.rsplit('/').next().unwrap_or(path) == fname)
                    {
                        size.add(name_row() + 2 * size_of::<String>())?;
                        size.text(path)?;
                    }
                }
                reservation.absorb(admit_working_set(gov, RESOURCE, &[(1, size.bytes())])?);
                if let IncludeResolve::Admitted(target) = resolve_include_target_raw(file, inc, headers, rejected) {
                    if let Some((path, _)) = exports.get_key_value(&target) {
                        if let Err(index) = queued.as_slice().binary_search(&path.as_str()) {
                            queued.try_insert(index, path.as_str())?;
                            pending.try_push(path.as_str())?;
                        }
                    }
                }
            }
        }
        Ok(reservation)
    }

    pub(super) fn admit_call_query(
        output: &mut ResolverOutputAdmission, call: &CppCallSite, ctx: &GlobalCppContext<'_>,
    ) -> Result<AdmissionGuard, ResourceBudgetError> {
        let cohort = call.callee_name.as_ref().map_or(0, |callee| ctx.query_cohort(callee));
        let mut bytes = SummaryCapacity::default();
        bytes.text(&call.raw_callee)?;
        bytes.texts(&call.enclosing_func_ck)?;
        bytes.strings(&call.scope_segments)?;
        for arg in &call.args {
            if let CppCallArg::ScalarIdent { ty, name } | CppCallArg::NonScalarIdent { ty, name } = arg {
                bytes.text(name)?;
                type_bytes(&mut bytes, ty)?;
            }
        }
        output.admit_query("cpp-call-query", &[
            (1, cohort), (2, bytes.bytes()), (1, size_of::<PartitionEdge>() + size_of::<UnresolvedReference>()),
        ])
    }

    pub(super) fn admit_filter(
        gov: &mut ResourceGovernor, edges: &[PartitionEdge], includers: Option<&BTreeSet<String>>,
    ) -> Result<AdmissionGuard, ResourceBudgetError> {
        let mut bytes = SummaryCapacity::default();
        for edge in edges.iter().filter(|edge| matches!(edge.fields().relation, RelationKind::Calls | RelationKind::Inherits)) {
            // Rejected edges may coexist with their diagnostic payload during partitioning.
            bytes.add(4 * size_of::<UnresolvedReference>() + 88)?;
            bytes.texts([&edge.src, &edge.dst, &edge.site_file])?;
            bytes.texts(edge.evidence.first())?;
        }
        if let Some(includers) = includers {
            names(&mut bytes, includers)?;
        }
        admit_working_set(gov, "cpp-header-filter", &[(1, bytes.bytes()), (edges.len(), size_of::<bool>())])
    }

    pub(super) struct IncluderAdmission {
        governor: ResourceGovernor,
        reservation: AdmissionGuard,
    }

    impl IncluderAdmission {
        pub(super) fn tu(&mut self, root: &str, ctx: &GlobalCppContext<'_>) -> Result<AdmissionGuard, ResourceBudgetError> {
            admit_tu(root, ctx.extractions, &ctx.admitted_headers, ctx.rejected_headers, &mut self.governor)
        }

        pub(super) fn retain(&mut self, header: &str, root: &str) -> Result<(), ResourceBudgetError> {
            self.reservation.absorb(admit_partition_index(&mut self.governor, "cpp-header-includers", &[
                (1, tree_row::<String, BTreeSet<String>>() + name_row()), (1, header.len()), (1, root.len()),
            ])?);
            Ok(())
        }
    }

    impl CppPartitionDriver {
        fn parse(&mut self, batch: &SourceBatch<'_>, scratch: &mut RustBatchScratch) -> Result<CppFileExtraction, ResourceBudgetError> {
            let parser = self.parser.get_or_insert_with(|| new_cpp_parser().expect("embedded C++ grammar"));
            let ext = extract_cpp_file_with_syntax(Some(parser), &batch.entry.rel_path, batch.bytes(), Some(scratch), |scratch, tree| {
                scratch.admit_syntax(tree.root_node(), |node| match node.kind() {
                    "function_definition" => size_of::<CppTopLevelItem>() + size_of::<CppSymbol>() + size_of::<crate::compact_ir::CompactNodeFields<'_>>(),
                    "declaration" | "field_declaration" | "namespace_definition" | "namespace_alias_definition"
                    | "alias_declaration" | "using_declaration" | "type_definition" | "preproc_if"
                    | "preproc_ifdef" | "preproc_def" | "preproc_function_def" => size_of::<CppTopLevelItem>(),
                    "class_specifier" | "struct_specifier" | "union_specifier" =>
                        size_of::<CppTopLevelItem>() + size_of::<CppSymbol>() + size_of::<crate::compact_ir::CompactNodeFields<'_>>(),
                    "preproc_include" => size_of::<CppTopLevelItem>() + size_of::<CppIncludeSite>(),
                    "call_expression" => size_of::<CppCallSite>(),
                    "parameter_declaration" | "pointer_declarator" | "reference_declarator" => size_of::<CppType>(),
                    "argument_list" => node.named_child_count() * size_of::<CppCallArg>(),
                    "base_class_clause" => node.named_child_count() * size_of::<CppBaseSpec>(),
                    "identifier" | "type_identifier" | "field_identifier" => size_of::<String>(),
                    _ => 0,
                }, |kind| matches!(kind, "qualified_identifier" | "template_type" | "field_expression"
                    | "parenthesized_expression" | "abstract_declarator" | "preproc_arg"))
            })?;
            parser.reset();
            Ok(ext)
        }
    }

    fn insert_cpp_summary(
        driver: &mut CppPartitionDriver, mut ext: CppFileExtraction, gov: &mut ResourceGovernor,
    ) -> Result<(), ResourceBudgetError> {
        let ordinals = ordinal_keys(&ext, gov)?;
        if !ordinals.keys.is_empty() {
            driver.ordinals.insert_at_path(&ext.rel_path, ordinals, SummaryCapacity::default(), gov)?;
        }
        ext.calls = Vec::new();
        ext.symbols = Vec::new();
        let bytes = export_capacity(&ext)?;
        driver.exports.insert(ext, |ext| std::borrow::Cow::Borrowed(ext.rel_path.as_str()), bytes, gov)
    }

    fn cpp_resolution_context<'a>(
        exports: &'a dyn SummaryLookup<CppFileExtraction>,
        ordinals: &'a dyn SummaryLookup<OrdinalKeys>,
        rejected: &'a BTreeSet<String>, gov: &mut ResourceGovernor,
    ) -> Result<(GlobalCppContext<'a>, BTreeMap<String, BTreeSet<String>>, AdmissionGuard, IncluderAdmission), ResourceBudgetError> {
        let bytes = model_capacity(exports, gov.uses_exact_vec_layouts())?;
        let model = admit_partition_index(gov, "cpp-provider-index", &[(1, bytes.bytes())])?;
        let ctx = GlobalCppContext::build(exports, rejected, Some(ordinals), Some(gov))?;
        let mut admission = IncluderAdmission {
            reservation: admit_partition_index(gov, "cpp-header-includers", &[])?,
            governor: gov.clone(),
        };
        let includers = collect_header_includers(&ctx, Some(&mut admission))?;
        Ok((ctx, includers, model, admission))
    }

    fn resolve_cpp_with_includers(
        ext: &CppFileExtraction, ctx: &GlobalCppContext<'_>, includers: &BTreeMap<String, BTreeSet<String>>,
        emit_declarations: bool, gov: &mut ResourceGovernor,
    ) -> Result<(CompactCppResolution, ResolverOutputAdmission, Option<AdmissionGuard>), ResourceBudgetError> {
        let mut output = ResolverOutputAdmission::new(gov)?;
        let filter_admission;
        let mut resolved = resolve_single_file(&ext.rel_path, ext, ctx, emit_declarations, Some(&mut output))?;
        filter_admission = if ext.is_header {
            Some(admit_filter(gov, &resolved.edges, includers.get(&ext.rel_path))?)
        } else {
            None
        };
        if filter_admission.is_some() {
            filter_header_relationships(ext, &mut resolved, includers.get(&ext.rel_path), ctx, Some(gov))?;
        }
        Ok((resolved, output, filter_admission))
    }

    pub(crate) fn resolve_cached_cpp_edits(
        rows: &mut Vec<HydratedPartitionFile>, batches: &SourceBatches<'_>,
        limits: priornoesis_storage::IrCacheLimits, gov: &mut ResourceGovernor,
    ) -> Result<(usize, usize), crate::ir_cache::CompactCacheLoadError> {
        validate_cpp_cache_headers_admitted(rows.iter(), limits, gov)?;
        let previous = crate::ir_cache::rebuild_partition_rows(rows, batches, crate::workspace_ir::PartitionKind::Cpp);
        let count = batches.entries(PartitionKind::Cpp).count();
        let _plan = admit_working_set(gov, "cpp-cache-edit-plan", &[
            (previous.len(), size_of::<Option<HydratedPartitionFile>>()),
            (count, size_of::<Option<HydratedPartitionFile>>() + size_of::<Option<(Vec<u8>, AdmissionGuard)>>()),
        ])?;
        let mut parser = CppPartitionDriver::default();
        let mut rejected_before = None;
        let mut decoded = 0;
        let mut old = previous.into_iter().peekable();
        let mut parsed = Vec::with_capacity(count);
        let mut validation = |row: &HydratedPartitionFile, gov: &mut ResourceGovernor| {
            let ((ext, _), guard) = decode_verified_cpp_file_admitted(
                row, limits, &mut decoded, &mut rejected_before, gov,
            )?;
            Ok::<_, crate::ir_cache::CompactCacheLoadError>((ext, guard))
        };
        let mut edits = 0;
        for entry in batches.entries(PartitionKind::Cpp) {
            while old.peek().is_some_and(|row| row.rel_path < entry.rel_path) {
                validation(&old.next().expect("peeked C++ cache row"), gov)?;
            }
            let row = old.next_if(|row| row.rel_path == entry.rel_path);
            let cached = row.as_ref().map(|row| validation(row, gov)).transpose()?;
            let unchanged = row.as_ref().is_some_and(|row| {
                let mut digest = [0; 32];
                hex::decode_to_slice(&row.content_blake3, &mut digest).is_ok()
                    && digest == entry.content_blake3
            });
            if let Some((ext, _hold)) = cached.filter(|_| unchanged) {
                insert_cpp_summary(&mut parser, ext, gov)?;
                parsed.push((row, None));
            } else {
                let batch = batches.read_batch(entry, gov)?;
                let mut scratch = batch.rust_scratch(gov)?;
                let ext = parser.parse(&batch, &mut scratch)?;
                let (payload, held) = encode_cpp_parsed_admitted(&ext, gov)?;
                parsed.push((None, Some((payload, held))));
                insert_cpp_summary(&mut parser, ext, gov)?;
                edits += 1;
            }
        }
        for row in old {
            validation(&row, gov)?;
        }
        let rejected = &batches.inventory.cpp_rejected_header_paths;
        let (ctx, includers, _model, _includer_storage) = cpp_resolution_context(
            &parser.exports, &parser.ordinals, rejected, gov,
        )?;
        // The original C++ incremental path re-resolves every translation
        // unit when an admitted source or the rejected-header set changes.
        for (row, edit) in parsed {
            let (ext, payload_len, _parsed_guard) = if let Some((payload, _hold)) = edit.as_ref() {
                let (ext, scratch) = decode_cpp_parsed_admitted(
                    payload, usize::MAX, limits.max_total_hydrated_bytes.max(payload.len()), &mut 0, gov, true,
                )?;
                (ext, payload.len(), scratch)
            } else {
                let row = row.as_ref().expect("C++ resolution requires a checked or freshly parsed payload");
                let parsed_bytes = row.parsed_payload_admitted(limits, gov)?;
                let (ext, scratch) = decode_cpp_parsed_admitted(
                    &parsed_bytes,
                    limits.max_blob_bytes,
                    limits.max_total_hydrated_bytes.max(parsed_bytes.len()),
                    &mut 0,
                    gov,
                    false,
                )?;
                (ext, parsed_bytes.len(), scratch)
            };
            let _working = admit_tu(&ext.rel_path, ctx.extractions, &ctx.admitted_headers, rejected, gov)?;
            let _ = payload_len;
            let (resolved, _output, _filter) = resolve_cpp_with_includers(&ext, &ctx, &includers, false, gov)?;
            rows.push(encode_cache_row_admitted(&ext.rel_path, &ext, &resolved, rejected, gov)?.into_hydrated(gov)?);
        }
        Ok((edits, rows.len()))
    }

    impl LanguagePartitionDriver for CppPartitionDriver {
        fn kind(&self) -> PartitionKind { PartitionKind::Cpp }

        fn extract_batch(
            &mut self, batch: &SourceBatch<'_>, sink: &mut CompactGraphSink, gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            let mut scratch = batch.rust_scratch(gov)?;
            let ext = self.parse(batch, &mut scratch)?;
            if !ext.is_admitted {
                return Ok(());
            }
            let summary = declaration_file(&ext.rel_path, &ext.module_name, &ext.content_blake3);
            let file = sink.emit_file(&summary, gov).map_err(compact_error)?;
            crate::partition_driver::visit_keyed_declarations(
                &ext.rel_path, &ext.symbols, |symbol| &symbol.key, gov,
                |key, symbol, gov| {
                    let fingerprint = symbol.and_then(|symbol| symbol.fingerprint.as_ref())
                        .map(|value| value.as_storage_string());
                    let fields = cpp_node_fields(&ext, key, symbol, fingerprint.as_deref());
                    sink.emit_node_fields(file, key, fields, gov).map_err(compact_error)
                },
            )?;
            insert_cpp_summary(self, ext, gov)?;
            Ok(())
        }

        fn resolve_partition(
            &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink,
            deps: &mut DependencySink, gov: &mut ResourceGovernor,
            mut cache_rows: Option<CacheRowVisitor<'_>>,
        ) -> Result<(), PublishError> {
            let exports = std::mem::take(&mut self.exports);
            let ordinals = std::mem::take(&mut self.ordinals);
            let rejected = &batches.inventory.cpp_rejected_header_paths;
            let (ctx, includers, _model, _includer_storage) =
                cpp_resolution_context(&exports, &ordinals, rejected, gov)?;
            let kind = self.kind();
            batches.process(kind, gov, |batch, gov| {
                if exports.get(&batch.entry.rel_path).is_none() {
                    return Ok(());
                }
                let mut scratch = batch.rust_scratch(gov)?;
                let ext = self.parse(batch, &mut scratch)?;
                let _working = admit_tu(&ext.rel_path, ctx.extractions, &ctx.admitted_headers, rejected, gov)?;
                let (resolved, _output, _filter) = resolve_cpp_with_includers(&ext, &ctx, &includers, false, gov)?;
                let summary = resolved.file_summary.as_ref().expect("C++ file summary");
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
        }
    }
}

fn validate_cpp_cache_headers<'a>(
    entries: impl IntoIterator<Item = &'a HydratedPartitionFile>,
) -> Result<(), IrCacheError> {
    validate_cpp_cache_headers_inner(entries, |e| {
        let (p_ver, _) = inspect_cpp_header(&e.parsed_payload)?;
        let (r_ver, _) = inspect_cpp_header(&e.resolved_payload)?;
        Ok((p_ver, r_ver))
    })
}

fn validate_cpp_cache_headers_admitted<'a>(
    entries: impl IntoIterator<Item = &'a HydratedPartitionFile>,
    limits: priornoesis_storage::IrCacheLimits,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<(), crate::ir_cache::CompactCacheLoadError> {
    validate_cpp_cache_headers_inner(entries, |e| {
        let p_bytes = e.parsed_payload_admitted(limits, gov)?;
        let (p_ver, _) = inspect_cpp_header(&p_bytes)?;
        drop(p_bytes);
        let r_bytes = e.resolved_payload_admitted(limits, gov)?;
        let (r_ver, _) = inspect_cpp_header(&r_bytes)?;
        Ok((p_ver, r_ver))
    })
}

fn validate_cpp_cache_headers_inner<'a, E: From<IrCacheError>>(
    entries: impl IntoIterator<Item = &'a HydratedPartitionFile>,
    mut inspect: impl FnMut(&HydratedPartitionFile) -> Result<(u32, u32), E>,
) -> Result<(), E> {
    let mut seen_ver: Option<u32> = None;
    for entry in entries {
        if entry.partition != "cpp" {
            return Err(IrCacheError::IncompatiblePartition(format!(
                "expected partition 'cpp', got '{}'",
                entry.partition
            )).into());
        }
        if !is_cpp_candidate_path(&entry.rel_path) {
            return Err(IrCacheError::IncompatiblePartition(format!(
                "non-C++ path '{}' in C++ cache partition",
                entry.rel_path
            )).into());
        }
        let (p_ver, r_ver) = inspect(entry)?;
        if p_ver != r_ver {
            return Err(IrCacheError::Codec(format!(
                "mixed CPPIRV framing between parsed ({p_ver}) and resolved ({r_ver}) for '{}'",
                entry.rel_path
            )).into());
        }
        if let Some(prev_ver) = seen_ver {
            if prev_ver != p_ver {
                return Err(IrCacheError::Codec(format!(
                    "mixed CPPIRV framing across C++ partition entries ({prev_ver} vs {p_ver})"
                )).into());
            }
        } else {
            seen_ver = Some(p_ver);
        }
    }
    if let Some(ver) = seen_ver {
        if ver != CPP_IR_CACHE_FORMAT_VER {
            return Err(IrCacheError::IncompatiblePartition(format!(
                "C++ cache payload version {ver} != expected {CPP_IR_CACHE_FORMAT_VER}"
            )).into());
        }
    }
    Ok(())
}
#[cfg(any(test, feature = "compact-test-support"))]

fn decode_verified_cpp_file(
    entry: &HydratedPartitionFile, max_blob_bytes: usize, max_total_bytes: usize, decoded_acc: &mut usize,
    expected_rejected_headers: &mut Option<BTreeSet<String>>,
) -> Result<(CppFileExtraction, PerFileResolution), IrCacheError> {
    decode_verified_cpp_payloads(
        entry,
        &entry.parsed_payload,
        &entry.resolved_payload,
        max_blob_bytes,
        max_total_bytes,
        decoded_acc,
        expected_rejected_headers,
    )
}

fn decode_verified_cpp_file_admitted(
    entry: &HydratedPartitionFile,
    limits: priornoesis_storage::IrCacheLimits,
    decoded_acc: &mut usize,
    expected_rejected_headers: &mut Option<(BTreeSet<String>, crate::resource::AdmissionGuard)>,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<((CppFileExtraction, PerFileResolution), crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    let parsed_bytes = entry.parsed_payload_admitted(limits, gov)?;
    let (ext, mut guard) = decode_cpp_parsed_admitted(
        &parsed_bytes, limits.max_blob_bytes, limits.max_total_hydrated_bytes, decoded_acc, gov, false,
    )?;
    drop(parsed_bytes);
    check_cpp_admission(entry, &ext)?;
    {
        let _validation = crate::ir_cache::admit_cache_working_set(gov, "cpp-cached-validation", &[(1, cpp_validation_bytes(&ext)?)])?;
        check_cpp_fingerprints(entry, &ext)?;
    }
    let resolved_bytes = entry.resolved_payload_admitted(limits, gov)?;
    let ((res, entry_rejected), resolved_guard) = decode_cpp_resolved_admitted(
        &resolved_bytes, limits.max_blob_bytes, limits.max_total_hydrated_bytes, decoded_acc, gov,
    )?;
    drop(resolved_bytes);
    guard.absorb(resolved_guard);
    let entry_rej_set: BTreeSet<String> = entry_rejected.into_iter().collect();
    match expected_rejected_headers {
        Some((prev_rej, _)) if prev_rej != &entry_rej_set => {
            return Err(IrCacheError::Integrity(format!(
                "mismatched rejected-header inventory in hydrated C++ entry '{}'",
                entry.rel_path
            )).into());
        }
        Some(_) => {}
        None => {
            let retained = cpp_rejected_heap(&entry_rej_set)?;
            *expected_rejected_headers = Some((entry_rej_set, guard.split_off(retained as u64)));
        }
    }
    check_cpp_resolution(entry, &ext, &res)?;
    Ok(((ext, res), guard))
}
#[cfg(any(test, feature = "compact-test-support"))]

fn decode_verified_cpp_payloads(
    entry: &HydratedPartitionFile,
    parsed_payload: &[u8],
    resolved_payload: &[u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
    expected_rejected_headers: &mut Option<BTreeSet<String>>,
) -> Result<(CppFileExtraction, PerFileResolution), IrCacheError> {
    let ext = decode_cpp_parsed_v1(
        parsed_payload,
        max_blob_bytes,
        max_total_bytes,
        decoded_acc,
    )?;
    check_cpp_admission(entry, &ext)?;
    check_cpp_fingerprints(entry, &ext)?;
    let (res, entry_rejected) = decode_cpp_resolved_v1(
        resolved_payload,
        max_blob_bytes,
        max_total_bytes,
        decoded_acc,
    )?;
    let entry_rej_set: BTreeSet<String> = entry_rejected.into_iter().collect();
    if let Some(prev_rej) = expected_rejected_headers {
        if prev_rej != &entry_rej_set {
            return Err(IrCacheError::Integrity(format!(
                "mismatched rejected-header inventory in hydrated C++ entry '{}'",
                entry.rel_path
            )));
        }
    } else {
        *expected_rejected_headers = Some(entry_rej_set);
    }
    check_cpp_resolution(entry, &ext, &res)?;
    Ok((ext, res))
}

fn check_cpp_admission(entry: &HydratedPartitionFile, ext: &CppFileExtraction) -> Result<(), IrCacheError> {
    if ext.rel_path != entry.rel_path
        || ext.admission_rule_ver != CPP_ADMISSION_RULE_VER
        || !ext.is_admitted
        || ext.is_header != is_cpp_header_path(&entry.rel_path)
    {
        return Err(IrCacheError::IncompatiblePartition(format!(
            "invalid or incompatible C++ admission metadata for '{}'",
            entry.rel_path
        )));
    }
    Ok(())
}

fn check_cpp_fingerprints(entry: &HydratedPartitionFile, ext: &CppFileExtraction) -> Result<(), IrCacheError> {
    if ext.body_fp != entry.content_blake3
        || ext.body_fp != entry.body_fp
        || recompute_cpp_provider_fp(ext) != entry.file_resolution_fp
        || recompute_cpp_resolution_fp(ext) != entry.resolution_fp
    {
        return Err(IrCacheError::IncompatiblePartition(format!(
            "stale or mismatched C++ cache metadata for '{}'",
            entry.rel_path
        )));
    }
    Ok(())
}

fn check_cpp_resolution(entry: &HydratedPartitionFile, ext: &CppFileExtraction, res: &PerFileResolution) -> Result<(), IrCacheError> {
    let summary = res.file_summary.as_ref().ok_or_else(|| {
        IrCacheError::Integrity(format!(
            "missing FileIrSummary in hydrated C++ entry '{}'",
            entry.rel_path
        ))
    })?;
    if summary.rel_path != entry.rel_path
        || summary.content_blake3 != entry.content_blake3
        || summary.body_fp != ext.body_fp
        || summary.resolution_fp != ext.resolution_fp
    {
        return Err(IrCacheError::Integrity(format!(
            "summary mismatch during C++ hydration for '{}'",
            entry.rel_path
        )));
    }
    if res.deps != entry.expected_file_deps || res.waiters != entry.expected_waiter_keys {
        return Err(IrCacheError::Integrity(format!(
            "dependency/waiter mismatch during C++ hydration for '{}'",
            entry.rel_path
        )));
    }
    Ok(())
}

pub(crate) fn cached_cpp_inventory_matches(
    first: &HydratedPartitionFile, rejected: &BTreeSet<String>,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<bool, crate::ir_cache::CompactCacheLoadError> {
    let resolved_bytes = first.resolved_payload_admitted(priornoesis_storage::IrCacheLimits::default(), gov)?;
    let (_, bytes) = inspect_cpp_header(&resolved_bytes)?;
    crate::ir_cache::with_checked_cache_archive::<CppResolvedDto, _>(
        bytes, gov, "cpp-cached-header-inventory", |resolved| {
            Ok(resolved.known_rejected_headers.len() == rejected.len()
                && resolved.known_rejected_headers.iter().zip(rejected)
                    .all(|(old, live)| old.as_str() == live))
        },
    )
}

pub(crate) fn emit_cached_cpp(
    rows: &[HydratedPartitionFile], limits: priornoesis_storage::IrCacheLimits,
    sink: &mut crate::compact_ir::CompactGraphSink,
    mut relationships: Option<&mut crate::partition_driver::DependencySink>,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<(), crate::ir_cache::CompactCacheLoadError> {
    use crate::partition_driver::{compact_error, visit_borrowed_declarations};
    use crate::workspace_ir::PartitionKind;

    if relationships.is_none() {
        validate_cpp_cache_headers_admitted(rows, limits, gov)?;
    }
    let mut rejected = None;
    let mut decoded = 0;
    for row in rows {
        if let Some(deps) = relationships.as_deref_mut() {
            let (resolved, _resolved_guard) = {
                let resolved_bytes = row.resolved_payload_admitted(limits, gov)?;
                let ((resolved, _), guard) = decode_cpp_resolved_admitted(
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
            deps.emit(sink, PartitionKind::Cpp, &row.rel_path, resolved.deps.iter().map(String::as_str),
                resolved.waiters.iter().map(String::as_str), false, gov)?;
        } else {
            let ((_, resolved), _file_guard) = decode_verified_cpp_file_admitted(
                row, limits, &mut decoded, &mut rejected, gov,
            )?;
            let summary = resolved.file_summary.as_ref().expect("validated C++ cached summary");
            let file = sink.emit_file(summary, gov).map_err(compact_error)?;
            visit_borrowed_declarations(
                &resolved.nodes, |node| node.canonical_key.as_str(), gov,
                |key, node, gov| sink.emit_node_fields(file, key, node.compact_fields(), gov).map_err(compact_error),
            )?;
        }
    }
    Ok(())
}

pub(crate) use compact_driver::{resolve_cached_cpp_edits, CppPartitionDriver};

#[cfg(all(test, feature = "compact-test-support"))]
#[test]
fn s3c_cpp_streaming_projection() {

    let root = tempfile::tempdir().unwrap();
    let sources = BTreeMap::from([
        ("clean.hpp".to_owned(), b"#pragma once\ninline int clean_leaf(int x) { return x; }\ninline int clean_call(int x) { return clean_leaf(x); }\n".to_vec()),
        ("clean_a.cpp".to_owned(), b"#include \"clean.hpp\"\nint clean_a() { return clean_call(1); }\n".to_vec()),
        ("clean_b.cpp".to_owned(), b"#include \"clean.hpp\"\nint clean_b() { return clean_call(2); }\n".to_vec()),
        ("shared.hpp".to_owned(), b"#pragma once\nstruct MixBase {};\nstruct Derived : MixBase {};\ninline int pub_leaf(int x) { return x; }\ninline int pub_call(int x) { return pub_leaf(x); }\n".to_vec()),
        ("mix_a.cpp".to_owned(), b"struct MixBase {};\n#include \"shared.hpp\"\n".to_vec()),
        ("mix_b.cpp".to_owned(), b"#define pub_leaf other\n#include \"shared.hpp\"\n".to_vec()),
        ("mix_c.cpp".to_owned(), b"#include \"shared.hpp\"\n".to_vec()),
        ("cycle_a.hpp".to_owned(), b"#ifndef CYCLE_A\n#define CYCLE_A\n#include \"cycle_b.hpp\"\n#endif\n".to_vec()),
        ("cycle_b.hpp".to_owned(), b"#ifndef CYCLE_B\n#define CYCLE_B\n#include \"cycle_a.hpp\"\n#endif\n".to_vec()),
        ("cycle.cpp".to_owned(), b"#include \"cycle_a.hpp\"\nint cycle_entry() { return 1; }\n".to_vec()),
    ]);
    for (path, bytes) in &sources {
        std::fs::write(root.path().join(path), bytes).unwrap();
    }
    let legacy = crate::workspace_ir::WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &sources, &BTreeMap::new(),
    ).unwrap();
    crate::cpp_lang::reset_cpp_thread_parse_stats();
    let opts = crate::scanner::ScanOptions::default();
    let scan = crate::scanner::scan_workspace_inventory_with_options(root.path(), &Default::default(), opts).unwrap();
    let mut governor = ResourceGovernor::new(crate::resource::ResourceBudgetConfig::default());
    let compact = crate::workspace_ir::WorkspaceGraphBuilder::build_compact_for_publish(
        root.path(), &scan, opts.enabled_langs_mask, &mut governor,
    ).unwrap();
    assert_eq!(crate::cpp_lang::cpp_thread_parse_stats().file_parse_calls, 20);
    let graph = compact.to_legacy_graph_ir_for_test().unwrap();
    assert_eq!(&graph, legacy.graph());
    assert!(graph.edges.iter().any(|edge|
        edge.relation == RelationKind::Calls && edge.provenance.site_file == "clean.hpp"));
    assert!(graph.unresolved_references.iter().any(|u|
        u.file == "cycle_a.hpp" && u.reason == UnresolvedRefReason::ReExportCycle));
    assert!(graph.unresolved_references.iter().any(|u|
        u.file == "shared.hpp" && u.reason == UnresolvedRefReason::MacroOrCfgUnsupported));
    assert_eq!(
        graph.dependencies.forward_deps.get("shared.hpp"),
        Some(&BTreeSet::from(["mix_a.cpp".to_owned(), "mix_b.cpp".to_owned()])),
    );
    drop(compact);
    assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
    for boundary in ["parser-collections", "cpp-tu-working", "cpp-header-includers", "cpp-header-filter"] {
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
    fn s4_hydration_cpp_decode_admission_covers_parsed_and_resolved_heavy_rows() {
        let limits = priornoesis_storage::IrCacheLimits::default();
        for (calls, decls) in [(0usize, 0usize), (25, 0), (40, 30), (3_500, 0), (7_000, 0), (0, 2_000), (3_500, 2_000)] {
            let body: String = (0..calls).map(|i| format!("    missing_target_{i:05}(x + {});\n", i % 7)).collect();
            let defs: String = (0..decls).map(|i| format!("int declared_{i:05}(int a, const char* b) {{ return a; }}\n")).collect();
            let mut srcs = BTreeMap::new();
            srcs.insert("src/heavy.cpp".to_string(), format!("#include \"tiny.hpp\"\nnamespace app {{\nclass Holder {{ public: int field; }};\n{defs}void heavy_entry(int x) {{\n{body}}}\n}}\n").into_bytes());
            srcs.insert("src/tiny.hpp".to_string(), b"#pragma once\nint tiny_value();\n".to_vec());
            srcs.insert("src/tiny.cpp".to_string(), b"#include \"tiny.hpp\"\nint tiny_value() { return 1; }\n".to_vec());
            let rows = rows(CppGraphBuilder::build_from_sources(&srcs).export_cache_entries().unwrap());
            for row in &rows {
                let label = format!("cpp calls={calls} decls={decls} {}", row.rel_path);
                covered_and_denied(&format!("{label} parsed"), |gov| {
                    decode_cpp_parsed_admitted(&row.parsed_payload, limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut 0, gov, false)
                });
                covered_and_denied(&format!("{label} resolved"), |gov| {
                    decode_cpp_resolved_admitted(&row.resolved_payload, limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut 0, gov)
                });
                covered_and_denied(&format!("{label} file"), |gov| {
                    let mut rejected = None;
                    let decoded = decode_verified_cpp_file_admitted(row, limits, &mut 0, &mut rejected, gov)?;
                    Ok((decoded, rejected))
                });
                let source = covered(&format!("{label} edit source"), None, |gov| {
                    decode_cpp_parsed_admitted(&row.parsed_payload, usize::MAX, usize::MAX, &mut 0, gov, true)
                }).unwrap();
                let denied = covered(&format!("{label} edit source tight"), Some(source.peak_transient - 1), |gov| {
                    decode_cpp_parsed_admitted(&row.parsed_payload, usize::MAX, usize::MAX, &mut 0, gov, true)
                });
                assert!(matches!(denied, Err(crate::ir_cache::CompactCacheLoadError::Resource(ResourceBudgetError::WorkingBudgetExceeded { .. }))),
                    "{label}: source decode denial is a genuine budget failure, got {denied:?}");
            }
        }
    }
}
