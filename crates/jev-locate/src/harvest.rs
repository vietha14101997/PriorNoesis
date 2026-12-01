use crate::freshness::{
    FreshnessStateKind, HarvestProvenanceAuthority, HarvestProvenanceSummary, HarvestViewHandle,
    Stage0Session,
};
use crate::DEFAULT_WIDE_LIMIT;
use jev_graph::{
    tokenize_index_terms, FileCapability, FileId, FileUnresolvedItems, GraphIndexView,
    GraphNodeRef, GraphViewCapabilities, NodeAstFp, NodeId, TopologyCompleteness,
};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub const DEFAULT_MAX_QUERY_BYTES: usize = 4_096;
pub const HARD_MAX_QUERY_BYTES: usize = 16_384;
pub const DEFAULT_MAX_INPUT_ITEMS_PER_FIELD: usize = 128;
pub const HARD_MAX_INPUT_ITEMS_PER_FIELD: usize = 512;
pub const DEFAULT_MAX_TOTAL_INPUT_BYTES: usize = 65_536;
pub const HARD_MAX_TOTAL_INPUT_BYTES: usize = 65_536;
pub const DEFAULT_MAX_SCOPE_PREFIX_BYTES: usize = 4_096;
pub const HARD_MAX_SCOPE_PREFIX_BYTES: usize = 4_096;
pub const DEFAULT_MAX_QUERY_TOKENS: usize = 64;
pub const HARD_MAX_QUERY_TOKENS: usize = 128;
pub const DEFAULT_PER_CHANNEL_RAW_LIMIT: usize = 256;
pub const HARD_MAX_PER_CHANNEL_RAW_LIMIT: usize = 1_024;
pub const DEFAULT_MAX_UNIQUE_FILES_CONSIDERED: usize = 512;
pub const HARD_MAX_UNIQUE_FILES_CONSIDERED: usize = 2_048;
pub const DEFAULT_MAX_SYMBOLS_PER_CANDIDATE: usize = 16;
pub const HARD_MAX_SYMBOLS_PER_CANDIDATE: usize = 64;
pub const DEFAULT_MAX_INTERMEDIATE_RETAINED_BYTES: usize = 2 * 1024 * 1024;
pub const HARD_MAX_INTERMEDIATE_RETAINED_BYTES: usize = 8 * 1024 * 1024;
pub const HARD_MAX_WIDE_LIMIT: usize = 256;
pub const DEFAULT_MAX_RESULT_DTO_BYTES: usize = 1024 * 1024;
pub const HARD_MAX_RESULT_DTO_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SearchTermMode {
    #[default]
    MergeWithQuery,
    OverrideQuery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarvestBudgets {
    pub max_query_bytes: usize,
    pub max_input_items_per_field: usize,
    pub max_total_input_bytes: usize,
    pub max_scope_prefix_bytes: usize,
    pub max_query_tokens: usize,
    pub per_channel_raw_limit: usize,
    pub max_unique_files_considered: usize,
    pub max_symbols_per_candidate: usize,
    pub max_intermediate_retained_bytes: usize,
    pub wide_limit: usize,
    pub max_result_dto_estimated_bytes: usize,
}

impl Default for HarvestBudgets {
    fn default() -> Self {
        Self {
            max_query_bytes: DEFAULT_MAX_QUERY_BYTES,
            max_input_items_per_field: DEFAULT_MAX_INPUT_ITEMS_PER_FIELD,
            max_total_input_bytes: DEFAULT_MAX_TOTAL_INPUT_BYTES,
            max_scope_prefix_bytes: DEFAULT_MAX_SCOPE_PREFIX_BYTES,
            max_query_tokens: DEFAULT_MAX_QUERY_TOKENS,
            per_channel_raw_limit: DEFAULT_PER_CHANNEL_RAW_LIMIT,
            max_unique_files_considered: DEFAULT_MAX_UNIQUE_FILES_CONSIDERED,
            max_symbols_per_candidate: DEFAULT_MAX_SYMBOLS_PER_CANDIDATE,
            max_intermediate_retained_bytes: DEFAULT_MAX_INTERMEDIATE_RETAINED_BYTES,
            wide_limit: DEFAULT_WIDE_LIMIT,
            max_result_dto_estimated_bytes: DEFAULT_MAX_RESULT_DTO_BYTES,
        }
    }
}

impl HarvestBudgets {
    /// Enforce non-bypassable hard upper ceilings before Stage 1 input normalization (`S03` / `RC-FINAL-02`).
    pub fn validate(&self) -> Result<(), HarvestError> {
        let checks = [
            ("max_query_bytes", self.max_query_bytes, HARD_MAX_QUERY_BYTES),
            (
                "max_input_items_per_field",
                self.max_input_items_per_field,
                HARD_MAX_INPUT_ITEMS_PER_FIELD,
            ),
            (
                "max_total_input_bytes",
                self.max_total_input_bytes,
                HARD_MAX_TOTAL_INPUT_BYTES,
            ),
            (
                "max_scope_prefix_bytes",
                self.max_scope_prefix_bytes,
                HARD_MAX_SCOPE_PREFIX_BYTES,
            ),
            ("max_query_tokens", self.max_query_tokens, HARD_MAX_QUERY_TOKENS),
            (
                "per_channel_raw_limit",
                self.per_channel_raw_limit,
                HARD_MAX_PER_CHANNEL_RAW_LIMIT,
            ),
            (
                "max_unique_files_considered",
                self.max_unique_files_considered,
                HARD_MAX_UNIQUE_FILES_CONSIDERED,
            ),
            (
                "max_symbols_per_candidate",
                self.max_symbols_per_candidate,
                HARD_MAX_SYMBOLS_PER_CANDIDATE,
            ),
            (
                "max_intermediate_retained_bytes",
                self.max_intermediate_retained_bytes,
                HARD_MAX_INTERMEDIATE_RETAINED_BYTES,
            ),
            ("wide_limit", self.wide_limit, HARD_MAX_WIDE_LIMIT),
            (
                "max_result_dto_estimated_bytes",
                self.max_result_dto_estimated_bytes,
                HARD_MAX_RESULT_DTO_BYTES,
            ),
        ];
        for (resource, actual, limit) in checks {
            if actual > limit {
                return Err(HarvestError::BudgetExceeded {
                    resource,
                    actual,
                    limit,
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HarvestRequest {
    pub query: String,
    pub canonical_keys: Vec<String>,
    pub file_paths: Vec<String>,
    pub path_prefixes: Vec<String>,
    pub short_names: Vec<String>,
    pub symbol_prefixes: Vec<String>,
    pub search_terms: Vec<String>,
    pub search_term_mode: SearchTermMode,
    pub scope_prefix: Option<String>,
    pub budgets: HarvestBudgets,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarvestChannel {
    CanonicalKey = 0,
    FilePath = 1,
    ShortNameExact = 2,
    ShortNamePrefix = 3,
    PathPrefix = 4,
    LexicalSearchDelta = 5,
    LexicalSearchBase = 6,
    LexicalSearchUnverifiedExternal = 7,
}

impl HarvestChannel {
    pub const fn tier(self) -> u8 {
        self as u8
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CanonicalKey => "canonical_key",
            Self::FilePath => "file_path",
            Self::ShortNameExact => "short_name_exact",
            Self::ShortNamePrefix => "short_name_prefix",
            Self::PathPrefix => "path_prefix",
            Self::LexicalSearchDelta => "lexical_search_delta",
            Self::LexicalSearchBase => "lexical_search_base",
            Self::LexicalSearchUnverifiedExternal => "lexical_search_unverified_external",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateSource {
    BaseSnapshot,
    DirtyDelta,
    UnverifiedExternal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScoreComparability {
    BaseSnapshotBm25,
    DeltaOverlayBm25Local,
    UnverifiedExternalScore,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LexicalScoreRecord {
    pub score: f32,
    pub comparability: ScoreComparability,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedSymbol {
    pub node_id: NodeId,
    pub canonical_key: String,
    pub name: String,
    pub kind: String,
    pub start_line: u32,
    pub end_line: u32,
    pub ast_fp: NodeAstFp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommunityMetadata {
    pub id: u32,
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HarvestCandidate {
    pub rel_path: String,
    pub file_id: Option<FileId>,
    pub view_generation_id: String,
    pub source: CandidateSource,
    pub best_channel: HarvestChannel,
    pub channels: Vec<HarvestChannel>,
    pub matched_symbols: Vec<MatchedSymbol>,
    pub lexical_score: Option<LexicalScoreRecord>,
    pub file_capability: Option<FileCapability>,
    pub unresolved_items: FileUnresolvedItems,
    pub community: Option<CommunityMetadata>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HarvestDiagnostics {
    pub total_raw_matches: usize,
    pub deduplicated_count: usize,
    pub truncated_count: usize,
    pub upstream_channel_saturated: bool,
    pub exhaustive_global_top_k_guaranteed: bool,
    pub channel_counts: BTreeMap<String, usize>,
    pub capabilities: GraphViewCapabilities,
    pub topology_completeness: TopologyCompleteness,
    pub provenance_authority: HarvestProvenanceAuthority,
    pub freshness_state_kind: Option<FreshnessStateKind>,
    pub search_score_comparability_note: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HarvestResult {
    pub view_generation_id: String,
    pub source_revision: Option<String>,
    pub provenance: HarvestProvenanceSummary,
    pub candidates: Vec<HarvestCandidate>,
    pub diagnostics: HarvestDiagnostics,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HarvestError {
    #[error("stage 0 session state '{0:?}' is not usable for harvesting")]
    SessionNotUsable(FreshnessStateKind),
    #[error("composed dirty view '{generation_id}' rejected by clean external constructor")]
    ComposedDirtyViewRejectedAsClean { generation_id: String },
    #[error("inconsistent graph view reference: {0}")]
    InconsistentViewReference(String),
    #[error("harvest budget '{resource}' exceeded: actual {actual} > limit {limit}")]
    BudgetExceeded {
        resource: &'static str,
        actual: usize,
        limit: usize,
    },
}

fn normalize_path_token(s: &str) -> String {
    s.trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string()
}

fn precheck_input_fields(req: &HarvestRequest, budgets: &HarvestBudgets) -> Result<(), HarvestError> {
    if req.query.len() > budgets.max_query_bytes {
        return Err(HarvestError::BudgetExceeded {
            resource: "max_query_bytes",
            actual: req.query.len(),
            limit: budgets.max_query_bytes,
        });
    }
    if let Some(ref scope) = req.scope_prefix {
        if scope.len() > budgets.max_scope_prefix_bytes {
            return Err(HarvestError::BudgetExceeded {
                resource: "max_scope_prefix_bytes",
                actual: scope.len(),
                limit: budgets.max_scope_prefix_bytes,
            });
        }
    }

    let fields: [(&'static str, &[String]); 6] = [
        ("max_input_items_per_field(canonical_keys)", &req.canonical_keys),
        ("max_input_items_per_field(file_paths)", &req.file_paths),
        ("max_input_items_per_field(path_prefixes)", &req.path_prefixes),
        ("max_input_items_per_field(short_names)", &req.short_names),
        ("max_input_items_per_field(symbol_prefixes)", &req.symbol_prefixes),
        ("max_input_items_per_field(search_terms)", &req.search_terms),
    ];
    let mut total_bytes: usize = 0;
    for (resource, items) in fields {
        if items.len() > budgets.max_input_items_per_field {
            return Err(HarvestError::BudgetExceeded {
                resource,
                actual: items.len(),
                limit: budgets.max_input_items_per_field,
            });
        }
        for s in items {
            total_bytes = total_bytes.saturating_add(s.len());
            if total_bytes > budgets.max_total_input_bytes {
                return Err(HarvestError::BudgetExceeded {
                    resource: "max_total_input_bytes",
                    actual: total_bytes,
                    limit: budgets.max_total_input_bytes,
                });
            }
        }
    }
    Ok(())
}

fn normalize_ident_list(raw: &[String], max_items: usize, resource: &'static str) -> Result<Vec<String>, HarvestError> {
    if raw.len() > max_items {
        return Err(HarvestError::BudgetExceeded {
            resource,
            actual: raw.len(),
            limit: max_items,
        });
    }
    let mut set = BTreeSet::new();
    for s in raw {
        let t = s.trim();
        if !t.is_empty() {
            set.insert(t.to_string());
        }
    }
    Ok(set.into_iter().collect())
}

fn normalize_path_list(raw: &[String], max_items: usize, resource: &'static str) -> Result<Vec<String>, HarvestError> {
    if raw.len() > max_items {
        return Err(HarvestError::BudgetExceeded {
            resource,
            actual: raw.len(),
            limit: max_items,
        });
    }
    let mut set = BTreeSet::new();
    for s in raw {
        let norm = normalize_path_token(s);
        if !norm.is_empty() {
            set.insert(norm);
        }
    }
    Ok(set.into_iter().collect())
}

fn provenance_summary_string_bytes(p: &HarvestProvenanceSummary) -> usize {
    p.effective_view_generation_id.len()
        + p.base_snapshot_generation_id.len()
        + p.base_payload_binding_hex.len()
        + p.delta_payload_binding_hex.as_ref().map_or(0, String::len)
        + p.dirty_change_set_digest_hex.len()
        + p.admitted_delta_paths.iter().map(String::len).sum::<usize>()
        + p.shadowed_base_paths.iter().map(String::len).sum::<usize>()
        + p.unsupported_or_rejected_dirty_paths
            .iter()
            .map(String::len)
            .sum::<usize>()
}

struct FileAccumulator {
    rel_path: String,
    file_id: Option<FileId>,
    source: CandidateSource,
    channels: BTreeSet<HarvestChannel>,
    symbols_by_ck: BTreeMap<String, MatchedSymbol>,
    lexical_score: Option<LexicalScoreRecord>,
}

/// Primary production Stage-1 candidate harvester consuming an atomic verified `Stage0Session` (`S02`).
pub fn harvest_from_session(
    session: &Stage0Session,
    req: &HarvestRequest,
) -> Result<HarvestResult, HarvestError> {
    let handle = session.harvest_handle()?;
    harvest_with_handle(&handle, req)
}

/// Deterministic Stage-1 candidate harvester operating strictly behind a non-forgable `HarvestViewHandle`
/// and `&dyn GraphIndexView` (`S02` / zero CSR imports / zero bit-tag knowledge).
pub fn harvest_with_handle(
    handle: &HarvestViewHandle<'_>,
    req: &HarvestRequest,
) -> Result<HarvestResult, HarvestError> {
    let view = handle.view();
    let prov = handle.summary();

    let budgets = &req.budgets;
    budgets.validate()?;
    precheck_input_fields(req, budgets)?;

    let canonical_keys = normalize_ident_list(
        &req.canonical_keys,
        budgets.max_input_items_per_field,
        "max_input_items_per_field(canonical_keys)",
    )?;
    let file_paths = normalize_path_list(
        &req.file_paths,
        budgets.max_input_items_per_field,
        "max_input_items_per_field(file_paths)",
    )?;
    let path_prefixes = normalize_path_list(
        &req.path_prefixes,
        budgets.max_input_items_per_field,
        "max_input_items_per_field(path_prefixes)",
    )?;
    let short_names = normalize_ident_list(
        &req.short_names,
        budgets.max_input_items_per_field,
        "max_input_items_per_field(short_names)",
    )?;
    let symbol_prefixes = normalize_ident_list(
        &req.symbol_prefixes,
        budgets.max_input_items_per_field,
        "max_input_items_per_field(symbol_prefixes)",
    )?;

    let mut term_set = BTreeSet::new();
    match req.search_term_mode {
        SearchTermMode::MergeWithQuery => {
            for t in tokenize_index_terms(&req.query) {
                term_set.insert(t);
            }
            for s in &req.search_terms {
                for t in tokenize_index_terms(s) {
                    term_set.insert(t);
                }
            }
        }
        SearchTermMode::OverrideQuery => {
            for s in &req.search_terms {
                let low = s.trim().to_ascii_lowercase();
                if !low.is_empty() {
                    term_set.insert(low);
                }
            }
        }
    }
    if term_set.len() > budgets.max_query_tokens {
        return Err(HarvestError::BudgetExceeded {
            resource: "max_query_tokens",
            actual: term_set.len(),
            limit: budgets.max_query_tokens,
        });
    }
    let search_terms: Vec<String> = term_set.into_iter().collect();

    let scope_norm = req
        .scope_prefix
        .as_deref()
        .map(normalize_path_token)
        .filter(|s| !s.is_empty());

    let delta_paths = &prov.admitted_delta_paths;
    let shadowed_paths = &prov.shadowed_base_paths;
    let is_unverified_ext = prov.authority == HarvestProvenanceAuthority::UnverifiedExternalView;

    struct HarvestCollector<'a> {
        view: &'a dyn GraphIndexView,
        budgets: &'a HarvestBudgets,
        scope_prefix: &'a Option<String>,
        delta_paths: &'a BTreeSet<String>,
        shadowed_paths: &'a BTreeSet<String>,
        is_unverified_external: bool,
        by_file: BTreeMap<String, FileAccumulator>,
        channel_counts: BTreeMap<String, usize>,
        total_raw_matches: usize,
        retained_bytes: usize,
        upstream_channel_saturated: bool,
    }

    impl<'a> HarvestCollector<'a> {
        fn in_scope(&self, rel_path: &str) -> bool {
            let Some(ref scope) = self.scope_prefix else {
                return true;
            };
            if scope.is_empty() {
                return true;
            }
            rel_path.starts_with(scope)
        }

        fn sym_retained_bytes(n: &GraphNodeRef) -> usize {
            n.canonical_key.len() + n.name.len() + n.kind.len() + 64
        }

        fn account_retained_bytes(&mut self, add_bytes: usize) -> Result<(), HarvestError> {
            let next = self.retained_bytes.saturating_add(add_bytes);
            if next > self.budgets.max_intermediate_retained_bytes {
                return Err(HarvestError::BudgetExceeded {
                    resource: "max_intermediate_retained_bytes",
                    actual: next,
                    limit: self.budgets.max_intermediate_retained_bytes,
                });
            }
            self.retained_bytes = next;
            Ok(())
        }

        fn record_hit(
            &mut self,
            rel_path: String,
            file_id: Option<FileId>,
            channel: HarvestChannel,
            sym: Option<GraphNodeRef>,
            lex_score: Option<f32>,
        ) -> Result<(), HarvestError> {
            if !self.in_scope(&rel_path) {
                return Ok(());
            }
            // Reject dead/deleted paths from appearing in Stage 1 results
            if self.shadowed_paths.contains(&rel_path) && !self.delta_paths.contains(&rel_path) {
                return Ok(());
            }
            self.total_raw_matches += 1;
            let ch_key = channel.as_str();
            let ch_new_key = if self.channel_counts.contains_key(ch_key) {
                0
            } else {
                ch_key.len() + 16
            };
            if ch_new_key > 0 {
                self.account_retained_bytes(ch_new_key)?;
            }
            *self.channel_counts.entry(ch_key.to_string()).or_insert(0) += 1;

            if let Some(acc) = self.by_file.get_mut(&rel_path) {
                if acc.file_id.is_none() {
                    acc.file_id = file_id;
                }
                acc.channels.insert(channel);

                if let Some(n) = sym {
                    if !acc.symbols_by_ck.contains_key(&n.canonical_key)
                        && acc.symbols_by_ck.len() < self.budgets.max_symbols_per_candidate
                    {
                        let sym_bytes = Self::sym_retained_bytes(&n);
                        let next_bytes = self.retained_bytes.saturating_add(sym_bytes);
                        if next_bytes > self.budgets.max_intermediate_retained_bytes {
                            return Err(HarvestError::BudgetExceeded {
                                resource: "max_intermediate_retained_bytes",
                                actual: next_bytes,
                                limit: self.budgets.max_intermediate_retained_bytes,
                            });
                        }
                        self.retained_bytes = next_bytes;
                        let ast_fp = self.view.node_ast_fp(n.id);
                        acc.symbols_by_ck.insert(
                            n.canonical_key.clone(),
                            MatchedSymbol {
                                node_id: n.id,
                                canonical_key: n.canonical_key,
                                name: n.name,
                                kind: n.kind,
                                start_line: n.start_line,
                                end_line: n.end_line,
                                ast_fp,
                            },
                        );
                    }
                }

                if let Some(sc) = lex_score {
                    let comp = if self.is_unverified_external {
                        ScoreComparability::UnverifiedExternalScore
                    } else {
                        match acc.source {
                            CandidateSource::DirtyDelta => ScoreComparability::DeltaOverlayBm25Local,
                            CandidateSource::BaseSnapshot => ScoreComparability::BaseSnapshotBm25,
                            CandidateSource::UnverifiedExternal => {
                                ScoreComparability::UnverifiedExternalScore
                            }
                        }
                    };
                    acc.lexical_score = Some(LexicalScoreRecord {
                        score: sc,
                        comparability: comp,
                    });
                }
                return Ok(());
            }

            if self.by_file.len() >= self.budgets.max_unique_files_considered {
                self.upstream_channel_saturated = true;
                return Ok(());
            }

            let source = if self.is_unverified_external {
                CandidateSource::UnverifiedExternal
            } else if self.delta_paths.contains(&rel_path) {
                CandidateSource::DirtyDelta
            } else {
                CandidateSource::BaseSnapshot
            };

            let sym_if_admitted = sym.filter(|_| self.budgets.max_symbols_per_candidate > 0);
            let sym_bytes = sym_if_admitted.as_ref().map_or(0, Self::sym_retained_bytes);
            let entry_bytes = rel_path.len() + 128 + sym_bytes;
            self.account_retained_bytes(entry_bytes)?;

            let mut channels = BTreeSet::new();
            channels.insert(channel);
            let mut symbols_by_ck = BTreeMap::new();
            if let Some(n) = sym_if_admitted {
                let ast_fp = self.view.node_ast_fp(n.id);
                symbols_by_ck.insert(
                    n.canonical_key.clone(),
                    MatchedSymbol {
                        node_id: n.id,
                        canonical_key: n.canonical_key,
                        name: n.name,
                        kind: n.kind,
                        start_line: n.start_line,
                        end_line: n.end_line,
                        ast_fp,
                    },
                );
            }
            let lexical_score = lex_score.map(|sc| {
                let comp = if self.is_unverified_external {
                    ScoreComparability::UnverifiedExternalScore
                } else {
                    match source {
                        CandidateSource::DirtyDelta => ScoreComparability::DeltaOverlayBm25Local,
                        CandidateSource::BaseSnapshot => ScoreComparability::BaseSnapshotBm25,
                        CandidateSource::UnverifiedExternal => {
                            ScoreComparability::UnverifiedExternalScore
                        }
                    }
                };
                LexicalScoreRecord {
                    score: sc,
                    comparability: comp,
                }
            });

            self.by_file.insert(
                rel_path.clone(),
                FileAccumulator {
                    rel_path,
                    file_id,
                    source,
                    channels,
                    symbols_by_ck,
                    lexical_score,
                },
            );
            Ok(())
        }
    }

    let raw_cap = budgets.per_channel_raw_limit;
    let mut collector = HarvestCollector {
        view,
        budgets,
        scope_prefix: &scope_norm,
        delta_paths,
        shadowed_paths,
        is_unverified_external: is_unverified_ext,
        by_file: BTreeMap::new(),
        channel_counts: BTreeMap::new(),
        total_raw_matches: 0,
        retained_bytes: 0,
        upstream_channel_saturated: false,
    };

    // Channel 0: CanonicalKey
    for ck in &canonical_keys {
        if let Some(n) = view.lookup_symbol(ck) {
            let rp = view.file_path(n.file_id).ok_or_else(|| {
                HarvestError::InconsistentViewReference(format!(
                    "node {} returned orphaned file_id {}",
                    n.canonical_key, n.file_id.0
                ))
            })?;
            collector.record_hit(rp, Some(n.file_id), HarvestChannel::CanonicalKey, Some(n), None)?;
        }
    }

    // Channel 1: FilePath (`RC-FINAL-01`: bounded navigation without symbols_in_file DTO allocation)
    for fp in &file_paths {
        let fid = view.file_id(fp);
        if fid.is_some() || view.file_capability(fp).is_some() {
            let sym = view.representative_symbol_in_file(fp);
            collector.record_hit(fp.clone(), fid, HarvestChannel::FilePath, sym, None)?;
        }
    }

    // Channel 2: ShortNameExact
    for name in &short_names {
        let hits = view.lookup_symbols_by_name(name, raw_cap);
        if raw_cap > 0 && hits.len() >= raw_cap {
            collector.upstream_channel_saturated = true;
        }
        for n in hits {
            let rp = view.file_path(n.file_id).ok_or_else(|| {
                HarvestError::InconsistentViewReference(format!(
                    "short_name hit {} has missing file_id {}",
                    n.canonical_key, n.file_id.0
                ))
            })?;
            collector.record_hit(
                rp,
                Some(n.file_id),
                HarvestChannel::ShortNameExact,
                Some(n),
                None,
            )?;
        }
    }

    // Channel 3: ShortNamePrefix
    for pfx in &symbol_prefixes {
        let hits = view.lookup_symbols_by_prefix(pfx, raw_cap);
        if raw_cap > 0 && hits.len() >= raw_cap {
            collector.upstream_channel_saturated = true;
        }
        for n in hits {
            let rp = view.file_path(n.file_id).ok_or_else(|| {
                HarvestError::InconsistentViewReference(format!(
                    "prefix hit {} has missing file_id {}",
                    n.canonical_key, n.file_id.0
                ))
            })?;
            collector.record_hit(
                rp,
                Some(n.file_id),
                HarvestChannel::ShortNamePrefix,
                Some(n),
                None,
            )?;
        }
    }

    // Channel 4: PathPrefix (`RC-FINAL-01`: bounded file_id lookup without symbols_in_file)
    for pfx in &path_prefixes {
        let hits = view.files_with_prefix(pfx, raw_cap);
        if raw_cap > 0 && hits.len() >= raw_cap {
            collector.upstream_channel_saturated = true;
        }
        for rp in hits {
            let fid = view.file_id(&rp);
            collector.record_hit(rp, fid, HarvestChannel::PathPrefix, None, None)?;
        }
    }

    // Channels 5, 6 & 7: LexicalSearch (Delta / Base / UnverifiedExternal)
    if !search_terms.is_empty() && raw_cap > 0 {
        let hits = view.search_terms(&search_terms, raw_cap);
        if hits.len() >= raw_cap {
            collector.upstream_channel_saturated = true;
        }
        for h in hits {
            let Some(n) = view.node_by_id(h.node_id) else {
                return Err(HarvestError::InconsistentViewReference(format!(
                    "search_terms returned unknown NodeId({})",
                    h.node_id.0
                )));
            };
            let rp = view.file_path(n.file_id).ok_or_else(|| {
                HarvestError::InconsistentViewReference(format!(
                    "search_terms node {} has missing file_id {}",
                    n.id.0, n.file_id.0
                ))
            })?;
            let ch = if is_unverified_ext {
                HarvestChannel::LexicalSearchUnverifiedExternal
            } else if delta_paths.contains(&rp) {
                HarvestChannel::LexicalSearchDelta
            } else {
                HarvestChannel::LexicalSearchBase
            };
            collector.record_hit(rp, Some(n.file_id), ch, None, Some(h.score))?;
        }
    }

    let HarvestCollector {
        by_file,
        channel_counts,
        total_raw_matches,
        upstream_channel_saturated,
        ..
    } = collector;

    let view_caps = view.capabilities();
    let comm_names = view.community_names();
    let view_gen_id = view.generation_id();
    let view_source_rev = view.source_revision().map(str::to_string);
    let comparability_note = if is_unverified_ext {
        "UnverifiedExternalView attribution: external lexical scores carry UnverifiedExternalScore comparability and external candidates carry UnverifiedExternal source because backing dirty/base partitions are unverified."
            .to_string()
    } else {
        "Partitioned S1a retrieval: DeltaOverlayBm25Local scores (small delta corpus N) and BaseSnapshotBm25 scores (base corpus N) are incomparable and never compared across channels."
            .to_string()
    };

    // 4-Level Deterministic Total Order strictly AFTER deduplication and BEFORE wide_limit truncation:
    // 1. best_channel.tier() ASC
    // 2. Within Tier 5/6/7 (LexicalSearchDelta / LexicalSearchBase / LexicalSearchUnverifiedExternal) ONLY: score DESC
    // 3. channels.len() DESC
    // 4. rel_path ASC (UTF-8 total tiebreak)
    let mut ranked: Vec<FileAccumulator> = by_file.into_values().collect();
    ranked.sort_by(|a, b| {
        let a_best = *a.channels.first().expect("non-empty channel set");
        let b_best = *b.channels.first().expect("non-empty channel set");
        let t_cmp = a_best.tier().cmp(&b_best.tier());
        if t_cmp != Ordering::Equal {
            return t_cmp;
        }
        if matches!(
            a_best,
            HarvestChannel::LexicalSearchDelta
                | HarvestChannel::LexicalSearchBase
                | HarvestChannel::LexicalSearchUnverifiedExternal
        ) {
            let sa = a.lexical_score.as_ref().map(|s| s.score).unwrap_or(0.0);
            let sb = b.lexical_score.as_ref().map(|s| s.score).unwrap_or(0.0);
            let s_cmp = sb.total_cmp(&sa);
            if s_cmp != Ordering::Equal {
                return s_cmp;
            }
        }
        b.channels
            .len()
            .cmp(&a.channels.len())
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });

    let deduplicated_count = ranked.len();
    ranked.truncate(budgets.wide_limit);
    let truncated_count = deduplicated_count.saturating_sub(ranked.len());

    let mut candidates: Vec<HarvestCandidate> = Vec::with_capacity(ranked.len());
    let mut est_bytes: usize = view_gen_id.len()
        + view_source_rev.as_ref().map_or(0, String::len)
        + comparability_note.len()
        + provenance_summary_string_bytes(prov)
        + channel_counts.keys().map(String::len).sum::<usize>();
    if est_bytes > budgets.max_result_dto_estimated_bytes {
        return Err(HarvestError::BudgetExceeded {
            resource: "max_result_dto_estimated_bytes",
            actual: est_bytes,
            limit: budgets.max_result_dto_estimated_bytes,
        });
    }

    for acc in ranked {
        let channels: Vec<HarvestChannel> = acc.channels.into_iter().collect();
        let best_channel = *channels.first().expect("non-empty channel set");
        let matched_symbols: Vec<MatchedSymbol> = acc.symbols_by_ck.into_values().collect();
        let file_capability = view.file_capability(&acc.rel_path);
        let unresolved_items = view.unresolved_items_in_file(&acc.rel_path);
        let community = if matches!(
            view_caps.communities,
            jev_graph::CapabilitySupport::Supported
        ) {
            view.file_community_id(&acc.rel_path)
                .filter(|&cid| cid > 0)
                .map(|cid| CommunityMetadata {
                    id: cid,
                    name: comm_names.get((cid - 1) as usize).cloned(),
                })
        } else {
            None
        };

        let fc_bytes = file_capability.as_ref().map_or(0, |fc| {
            fc.language.len()
                + fc.parse_status.len()
                + fc.symbol_resolution.len()
                + fc.call_graph.len()
        });
        let comm_bytes = community
            .as_ref()
            .and_then(|c| c.name.as_ref())
            .map_or(0, String::len);
        let sym_bytes: usize = matched_symbols
            .iter()
            .map(|s| s.canonical_key.len() + s.name.len() + s.kind.len() + 64)
            .sum();
        est_bytes = est_bytes.saturating_add(
            acc.rel_path.len()
                + view_gen_id.len()
                + sym_bytes
                + fc_bytes
                + comm_bytes
                + 128,
        );
        if est_bytes > budgets.max_result_dto_estimated_bytes {
            return Err(HarvestError::BudgetExceeded {
                resource: "max_result_dto_estimated_bytes",
                actual: est_bytes,
                limit: budgets.max_result_dto_estimated_bytes,
            });
        }

        candidates.push(HarvestCandidate {
            rel_path: acc.rel_path,
            file_id: acc.file_id,
            view_generation_id: view_gen_id.to_string(),
            source: acc.source,
            best_channel,
            channels,
            matched_symbols,
            lexical_score: acc.lexical_score,
            file_capability,
            unresolved_items,
            community,
        });
    }

    Ok(HarvestResult {
        view_generation_id: view_gen_id.to_string(),
        source_revision: view_source_rev,
        provenance: prov.clone(),
        candidates,
        diagnostics: HarvestDiagnostics {
            total_raw_matches,
            deduplicated_count,
            truncated_count,
            upstream_channel_saturated,
            exhaustive_global_top_k_guaranteed: !upstream_channel_saturated
                && truncated_count == 0,
            channel_counts,
            capabilities: view_caps,
            topology_completeness: prov.topology_completeness.clone(),
            provenance_authority: prov.authority,
            freshness_state_kind: prov.freshness_state_kind,
            search_score_comparability_note: comparability_note,
        },
    })
}
