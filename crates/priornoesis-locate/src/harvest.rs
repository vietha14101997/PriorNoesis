use crate::freshness::{
    FreshnessStateKind, HarvestProvenanceAuthority, HarvestProvenanceSummary, HarvestViewHandle,
    Stage0Session,
};
use crate::DEFAULT_WIDE_LIMIT;
use priornoesis_graph::{
    tokenize_index_terms, CapabilitySupport, DocstringLimitHit, DocstringPartition,
    DocstringScanStatus, DocstringSearchError, DocstringSearchLimits, FileCapability, FileId,
    FileUnresolvedItems, GraphIndexView, GraphNodeRef, GraphViewCapabilities, LexicalPartition,
    NodeAstFp, NodeId, PartitionCoverage, PartitionedSearchError, PartitionedSearchQuota,
    TopologyCompleteness,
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
    StoredDocstringDelta = 8,
    StoredDocstringBase = 9,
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
            Self::StoredDocstringDelta => "stored_docstring_delta",
            Self::StoredDocstringBase => "stored_docstring_base",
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
    #[error("verified L3 harvest requires VerifiedStage0Session authority, found {found:?}")]
    NonSessionAuthorityRejected { found: HarvestProvenanceAuthority },
    #[error("composed dirty view '{generation_id}' rejected by clean external constructor")]
    ComposedDirtyViewRejectedAsClean { generation_id: String },
    #[error("inconsistent graph view reference: {0}")]
    InconsistentViewReference(String),
    #[error("resolved pinned identities ({resolved}) exceed Stage-1 wide_limit ({wide_limit})")]
    PinnedIdentityExceedsWideLimit { resolved: usize, wide_limit: usize },
    #[error("harvest budget '{resource}' exceeded: actual {actual} > limit {limit}")]
    BudgetExceeded {
        resource: &'static str,
        actual: usize,
        limit: usize,
    },
    #[error(transparent)]
    PartitionedSearch(#[from] PartitionedSearchError),
    #[error(transparent)]
    DocstringSearch(#[from] DocstringSearchError),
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
            priornoesis_graph::CapabilitySupport::Supported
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocstringEvidenceRecord {
    pub partition: DocstringPartition,
    pub matched_term_count: usize,
    pub matched_node_count: usize,
    pub matched_terms: Vec<String>,
}

impl DocstringEvidenceRecord {
    pub fn stage1_byte_charge(&self) -> usize {
        64 + self
            .matched_terms
            .iter()
            .map(|t| 16 + t.len())
            .sum::<usize>()
    }

    pub fn shortlist_byte_charge(&self) -> usize {
        32 + self
            .matched_terms
            .iter()
            .map(|t| 16 + t.len())
            .sum::<usize>()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DocstringDiscoveryPolicy {
    pub enabled: bool,
    pub limits: DocstringSearchLimits,
}

impl Default for DocstringDiscoveryPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            limits: DocstringSearchLimits::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HarvestL3Policy {
    pub quota: PartitionedSearchQuota,
    pub docstring_policy: DocstringDiscoveryPolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetrievalVocabularyScope {
    IndexedPathAndSymbolTokensOnly,
    IndexedPathSymbolAndBoundedStoredDocstrings,
    UnverifiedExternalVocabulary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelExecutionState {
    NotRequested,
    RequestedButUnavailable,
    ExecutedNoEligibleMatches,
    ExecutedLimitedVocabularyComplete,
    ExecutedSaturatedOrTruncated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetrievalSummaryStatus {
    UnavailableCoreCapability,
    UnverifiedExternal,
    DegradedPartialAndTruncated,
    TruncatedOrPossiblySaturated,
    PartialParseOrTopology,
    CompleteEmptyWithinObservedScope,
    CompleteWithinObservedScope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChannelCoverageRecord {
    pub channel: HarvestChannel,
    pub execution_state: ChannelExecutionState,
    pub executed: bool,
    pub raw_matched_count: usize,
    pub cap_limit: Option<usize>,
    pub exact_eligible_total: Option<usize>,
    pub proven_truncated_at_cap: bool,
    pub hit_cap_possibly_saturated: bool,
    pub scope_filter_applied_post_fetch: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PartitionCoverageRecord {
    pub partition: LexicalPartition,
    pub executed: bool,
    pub floor_requested: usize,
    pub floor_satisfied: usize,
    pub allocated_slots: usize,
    pub raw_eligible_returned: usize,
    pub exact_eligible_total: Option<usize>,
    pub fetch_limit: usize,
    pub proven_truncated_at_fetch: bool,
    pub hit_cap_possibly_saturated: bool,
    pub raw_fetch_limit_zero: bool,
    pub floor_limited_by_raw_fetch: bool,
    pub scope_filter_applied_post_fetch: bool,
    pub dropped_by_stage1_wide_limit: usize,
}

impl PartitionCoverageRecord {
    fn from_graph(c: &PartitionCoverage, dropped_by_wide: usize) -> Self {
        Self {
            partition: c.partition,
            executed: c.executed,
            floor_requested: c.floor_requested,
            floor_satisfied: c.floor_satisfied,
            allocated_slots: c.allocated_slots,
            raw_eligible_returned: c.raw_eligible_returned,
            exact_eligible_total: c.exact_eligible_total,
            fetch_limit: c.fetch_limit,
            proven_truncated_at_fetch: c.proven_truncated_at_fetch,
            hit_cap_possibly_saturated: c.hit_cap_possibly_saturated,
            raw_fetch_limit_zero: c.raw_fetch_limit_zero,
            floor_limited_by_raw_fetch: c.floor_limited_by_raw_fetch,
            scope_filter_applied_post_fetch: c.scope_filter_applied_post_fetch,
            dropped_by_stage1_wide_limit: dropped_by_wide,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocstringCoverageRecord {
    pub status: DocstringScanStatus,
    pub limit_hit: Option<DocstringLimitHit>,
    pub nodes_inspected: usize,
    pub non_empty_docstrings_inspected: usize,
    pub docstring_bytes_inspected: usize,
    pub per_node_truncations: usize,
    pub raw_matches_observed: usize,
    pub matching_files_observed: usize,
    pub truncated_file_candidates: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RetrievalCompleteness {
    pub summary: RetrievalSummaryStatus,
    pub vocabulary_scope: RetrievalVocabularyScope,
    pub core_capability_unavailable: bool,
    pub capability_unavailable: bool,
    pub optional_metadata_unavailable: bool,
    pub unsupported_capabilities: Vec<&'static str>,
    pub unverified_external: bool,
    pub upstream_saturated_or_truncated: bool,
    pub hit_cap_possibly_saturated: bool,
    pub proven_truncated: bool,
    pub downstream_truncated: bool,
    pub partial_parse_or_topology: bool,
    pub partial_parse_observed_in_admitted_candidates: bool,
    pub scope_filter_applied_post_fetch: bool,
    pub partition_floor_reduced_by_pinned_precedence: bool,
    pub exhaustive_repository_source_search: bool,
    pub empty_is_not_proof_of_absence: bool,
    pub empty_is_not_proof_of_source_absence: bool,
    pub empty_is_not_proof_of_indexed_absence: bool,
    pub channel_coverage: Vec<ChannelCoverageRecord>,
    pub delta_partition: PartitionCoverageRecord,
    pub base_partition: PartitionCoverageRecord,
    pub docstring_coverage: DocstringCoverageRecord,
    pub documented_limitations: Vec<&'static str>,
}

pub(crate) fn compute_summary_status(
    core_capability_unavailable: bool,
    unverified_external: bool,
    upstream_saturated_or_truncated: bool,
    downstream_truncated: bool,
    partial_parse_or_topology: bool,
    docstring_status: DocstringScanStatus,
    final_count: usize,
) -> RetrievalSummaryStatus {
    let doc_degraded = matches!(
        docstring_status,
        DocstringScanStatus::BudgetLimited
            | DocstringScanStatus::PossiblySaturated
            | DocstringScanStatus::UnsupportedCapability
    );
    let truncated_or_sat = upstream_saturated_or_truncated || downstream_truncated || doc_degraded;
    if core_capability_unavailable {
        RetrievalSummaryStatus::UnavailableCoreCapability
    } else if unverified_external {
        RetrievalSummaryStatus::UnverifiedExternal
    } else if partial_parse_or_topology && truncated_or_sat {
        RetrievalSummaryStatus::DegradedPartialAndTruncated
    } else if truncated_or_sat {
        RetrievalSummaryStatus::TruncatedOrPossiblySaturated
    } else if partial_parse_or_topology {
        RetrievalSummaryStatus::PartialParseOrTopology
    } else if final_count == 0 {
        RetrievalSummaryStatus::CompleteEmptyWithinObservedScope
    } else {
        RetrievalSummaryStatus::CompleteWithinObservedScope
    }
}

pub(crate) fn reconcile_completeness_for_final_count(
    c: &mut RetrievalCompleteness,
    final_count: usize,
    extra_downstream_truncated: bool,
) {
    if extra_downstream_truncated {
        c.downstream_truncated = true;
    }
    c.summary = compute_summary_status(
        c.core_capability_unavailable,
        c.unverified_external,
        c.upstream_saturated_or_truncated,
        c.downstream_truncated,
        c.partial_parse_or_topology,
        c.docstring_coverage.status,
        final_count,
    );
    c.exhaustive_repository_source_search = false;
    c.empty_is_not_proof_of_source_absence = final_count == 0;
    c.empty_is_not_proof_of_absence =
        final_count == 0 && c.summary != RetrievalSummaryStatus::CompleteEmptyWithinObservedScope;
    c.empty_is_not_proof_of_indexed_absence = c.empty_is_not_proof_of_absence;
}

pub(crate) struct VerifiedSessionSeal(());

pub(crate) struct PartitionedHarvestRecord {
    pub(crate) partition_local_ranks: BTreeMap<String, usize>,
    pub(crate) docstring_evidence: BTreeMap<String, DocstringEvidenceRecord>,
    pub(crate) requested_short_names: Vec<String>,
    pub(crate) normalized_query: String,
    pub(crate) requested_pinned_identities: usize,
    pub(crate) missing_absent_or_shadowed: usize,
    pub(crate) missing_out_of_scope: usize,
    pub(crate) trivial_exact_identity_eligible: bool,
    pub(crate) partition_floor_reduced_by_pinned_precedence: bool,
}

/// Opaque, session-bound verified Stage 1 harvest output (`ER-L3-01`).
///
/// Rejects mutating or forging Stage 1 candidates after harvest:
/// ```rust,compile_fail,E0596
/// fn check(verified: priornoesis_locate::VerifiedHarvest<'_>, fake: priornoesis_locate::HarvestCandidate) {
///     verified.result().candidates.push(fake);
/// }
/// ```
///
/// Rejects mutating `file_id` on an admitted candidate:
/// ```rust,compile_fail,E0594
/// fn check(verified: priornoesis_locate::VerifiedHarvest<'_>) {
///     let cand: &priornoesis_locate::HarvestCandidate = &verified.result().candidates[0];
///     cand.file_id = None;
/// }
/// ```
///
/// Rejects forging `CanonicalKey` into a candidate channel list:
/// ```rust,compile_fail,E0596
/// fn check(verified: priornoesis_locate::VerifiedHarvest<'_>) {
///     let cand: &priornoesis_locate::HarvestCandidate = &verified.result().candidates[0];
///     cand.channels.push(priornoesis_locate::HarvestChannel::CanonicalKey);
/// }
/// ```
///
/// Rejects mutating private `partitioned_result`:
/// ```rust,compile_fail,E0616
/// fn check(mut verified: priornoesis_locate::VerifiedHarvest<'_>) {
///     let _ = &mut verified.partitioned_result;
/// }
/// ```
///
/// Rejects mutating `source` partition attribution:
/// ```rust,compile_fail,E0594
/// fn check(verified: priornoesis_locate::VerifiedHarvest<'_>) {
///     let cand: &priornoesis_locate::HarvestCandidate = &verified.result().candidates[0];
///     cand.source = priornoesis_locate::CandidateSource::DirtyDelta;
/// }
/// ```
pub struct VerifiedHarvest<'s> {
    pub(crate) session_ptr: Option<usize>,
    pub(crate) view_data_ptr: usize,
    pub(crate) handle: HarvestViewHandle<'s>,
    pub(crate) _seal: VerifiedSessionSeal,
    partitioned_result: PartitionedHarvestRecord,
    pub(crate) raw_dto: HarvestResult,
    pub(crate) completeness: RetrievalCompleteness,
}

impl<'s> VerifiedHarvest<'s> {
    pub fn result(&self) -> &HarvestResult {
        &self.raw_dto
    }

    /// Returns read-only multi-dimensional retrieval completeness diagnostics:
    /// ```rust,compile_fail,E0594
    /// fn check(verified: priornoesis_locate::VerifiedHarvest<'_>) {
    ///     verified.completeness().exhaustive_repository_source_search = true;
    /// }
    /// ```
    pub fn completeness(&self) -> &RetrievalCompleteness {
        &self.completeness
    }

    pub fn view_generation_id(&self) -> &str {
        self.handle.summary().effective_view_generation_id.as_str()
    }

    pub fn docstring_evidence(&self) -> &BTreeMap<String, DocstringEvidenceRecord> {
        &self.partitioned_result.docstring_evidence
    }

    pub fn docstring_evidence_for(&self, rel_path: &str) -> Option<&DocstringEvidenceRecord> {
        self.partitioned_result.docstring_evidence.get(rel_path)
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        Option<usize>,
        usize,
        HarvestViewHandle<'s>,
        VerifiedSessionSeal,
        PartitionedHarvestRecord,
        HarvestResult,
        RetrievalCompleteness,
    ) {
        (
            self.session_ptr,
            self.view_data_ptr,
            self.handle,
            self._seal,
            self.partitioned_result,
            self.raw_dto,
            self.completeness,
        )
    }
}

pub(crate) const L3_DOCUMENTED_LIMITATIONS: &[&str] = &[
    "No full-source body/comment retrieval in L3.",
    "No guarantee of historical prefixed rationale comment extraction.",
    "No complete documentation-body search.",
    "No complete historical disk fallback equivalence.",
    "No exact historical scoring equivalence.",
    "No complete adapter-independent docstring extraction guarantee.",
    "Bounded docstring retrieval is not exhaustive repository source search.",
    "Inherited L2: PartialDirtyOverlay models dirty IR/postings independently without full-rebuild topology.",
    "Inherited L2: generic GraphIndexView doubles carry UnverifiedExternalView authority and incomparable external scores.",
    "Inherited L2: DeltaOverlayBm25Local and BaseSnapshotBm25 scores are incomparable.",
    "Inherited L2: bounds govern logical counts and logical UTF-8 payload byte estimates only (no OS allocator/RSS guarantee).",
];

struct L3FileAccumulator {
    rel_path: String,
    file_id: Option<FileId>,
    source: CandidateSource,
    channels: BTreeSet<HarvestChannel>,
    symbols_by_ck: BTreeMap<String, MatchedSymbol>,
    lexical_score: Option<LexicalScoreRecord>,
    partition_local_rank: Option<usize>,
    docstring_evidence: Option<DocstringEvidenceRecord>,
}

pub(crate) fn c2_tier_helper(ch: HarvestChannel) -> crate::rank::RankTier {
    match ch {
        HarvestChannel::CanonicalKey => crate::rank::RankTier::CanonicalKey,
        HarvestChannel::FilePath => crate::rank::RankTier::ExactFilePath,
        HarvestChannel::ShortNameExact => crate::rank::RankTier::ShortNameExact,
        HarvestChannel::ShortNamePrefix => crate::rank::RankTier::ShortNamePrefix,
        HarvestChannel::PathPrefix => crate::rank::RankTier::PathPrefix,
        HarvestChannel::LexicalSearchDelta | HarvestChannel::LexicalSearchBase => {
            crate::rank::RankTier::VerifiedLexicalOnly
        }
        HarvestChannel::StoredDocstringDelta | HarvestChannel::StoredDocstringBase => {
            crate::rank::RankTier::VerifiedStoredDocstringOnly
        }
        HarvestChannel::LexicalSearchUnverifiedExternal => {
            crate::rank::RankTier::UnverifiedExternalLexicalOnly
        }
    }
}

fn c2_tier_for_channels(channels: &BTreeSet<HarvestChannel>) -> u8 {
    c2_tier_helper(*channels.first().expect("non-empty channel set")).as_u8()
}

fn c2_eligible_channel_count(channels: &BTreeSet<HarvestChannel>) -> usize {
    channels
        .iter()
        .filter(|&&c| c != HarvestChannel::LexicalSearchUnverifiedExternal)
        .count()
}

fn compare_l3_accumulators(a: &L3FileAccumulator, b: &L3FileAccumulator) -> Ordering {
    let ta = c2_tier_for_channels(&a.channels);
    let tb = c2_tier_for_channels(&b.channels);
    ta.cmp(&tb)
        .then_with(|| c2_eligible_channel_count(&b.channels).cmp(&c2_eligible_channel_count(&a.channels)))
        .then_with(|| {
            if ta == 6 {
                let da = a.docstring_evidence.as_ref();
                let db = b.docstring_evidence.as_ref();
                let terms_cmp = db
                    .map_or(0, |d| d.matched_term_count)
                    .cmp(&da.map_or(0, |d| d.matched_term_count));
                if terms_cmp != Ordering::Equal {
                    return terms_cmp;
                }
                db.map_or(0, |d| d.matched_node_count)
                    .cmp(&da.map_or(0, |d| d.matched_node_count))
            } else {
                a.partition_local_rank
                    .unwrap_or(usize::MAX)
                    .cmp(&b.partition_local_rank.unwrap_or(usize::MAX))
            }
        })
        .then_with(|| a.rel_path.cmp(&b.rel_path))
}

struct HarvestStage1Raw {
    record: PartitionedHarvestRecord,
    raw_dto: HarvestResult,
    completeness: RetrievalCompleteness,
}

#[allow(clippy::too_many_arguments)]
fn execute_l3_stage1_harvest(
    view: &dyn GraphIndexView,
    prov: &HarvestProvenanceSummary,
    req: &HarvestRequest,
    policy: &HarvestL3Policy,
) -> Result<HarvestStage1Raw, HarvestError> {
    let budgets = &req.budgets;
    budgets.validate()?;
    precheck_input_fields(req, budgets)?;
    policy.quota.validate()?;
    policy.docstring_policy.limits.validate()?;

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
    let view_caps = view.capabilities();

    struct L3Collector<'a> {
        view: &'a dyn GraphIndexView,
        budgets: &'a HarvestBudgets,
        scope_prefix: &'a Option<String>,
        delta_paths: &'a BTreeSet<String>,
        shadowed_paths: &'a BTreeSet<String>,
        is_unverified_external: bool,
        by_file: BTreeMap<String, L3FileAccumulator>,
        channel_counts: BTreeMap<String, usize>,
        total_raw_matches: usize,
        retained_bytes: usize,
        upstream_channel_saturated: bool,
    }

    impl<'a> L3Collector<'a> {
        fn in_scope(&self, rel_path: &str) -> bool {
            let Some(ref scope) = self.scope_prefix else {
                return true;
            };
            scope.is_empty() || rel_path.starts_with(scope)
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

        #[allow(clippy::too_many_arguments)]
        fn record_hit(
            &mut self,
            rel_path: String,
            file_id: Option<FileId>,
            channel: HarvestChannel,
            sym: Option<GraphNodeRef>,
            lex_score: Option<f32>,
            partition_local_rank: Option<usize>,
            docstring_ev: Option<DocstringEvidenceRecord>,
        ) -> Result<(), HarvestError> {
            if !self.in_scope(&rel_path) {
                return Ok(());
            }
            if self.shadowed_paths.contains(&rel_path) && !self.delta_paths.contains(&rel_path) {
                return Ok(());
            }
            self.total_raw_matches += 1;
            let ch_key = channel.as_str();
            if !self.channel_counts.contains_key(ch_key) {
                self.account_retained_bytes(ch_key.len() + 16)?;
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
                        let next_bytes = self
                            .retained_bytes
                            .saturating_add(Self::sym_retained_bytes(&n));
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
                if acc.partition_local_rank.is_none() {
                    acc.partition_local_rank = partition_local_rank;
                }
                if let Some(dev) = docstring_ev {
                    if acc.docstring_evidence.is_none() {
                        let next_bytes = self.retained_bytes.saturating_add(dev.stage1_byte_charge());
                        if next_bytes > self.budgets.max_intermediate_retained_bytes {
                            return Err(HarvestError::BudgetExceeded {
                                resource: "max_intermediate_retained_bytes",
                                actual: next_bytes,
                                limit: self.budgets.max_intermediate_retained_bytes,
                            });
                        }
                        self.retained_bytes = next_bytes;
                        acc.docstring_evidence = Some(dev);
                    }
                }
                return Ok(());
            }

            if self.by_file.len() >= self.budgets.max_unique_files_considered {
                if matches!(
                    channel,
                    HarvestChannel::CanonicalKey | HarvestChannel::FilePath
                ) {
                    return Err(HarvestError::BudgetExceeded {
                        resource: "max_unique_files_considered",
                        actual: self.by_file.len().saturating_add(1),
                        limit: self.budgets.max_unique_files_considered,
                    });
                }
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
            let doc_bytes = docstring_ev
                .as_ref()
                .map_or(0, DocstringEvidenceRecord::stage1_byte_charge);
            let entry_bytes = rel_path.len() + 128 + sym_bytes + doc_bytes;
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
                L3FileAccumulator {
                    rel_path,
                    file_id,
                    source,
                    channels,
                    symbols_by_ck,
                    lexical_score,
                    partition_local_rank,
                    docstring_evidence: docstring_ev,
                },
            );
            Ok(())
        }
    }

    let raw_cap = budgets.per_channel_raw_limit;
    let mut collector = L3Collector {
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

    let requested_pinned_identities = canonical_keys.len() + file_paths.len();
    let mut distinct_resolved_pinned_files: BTreeSet<String> = BTreeSet::new();
    let mut missing_absent_or_shadowed = 0usize;
    let mut missing_out_of_scope = 0usize;

    // Channel 0: CanonicalKey
    let mut ck_raw = 0usize;
    for ck in &canonical_keys {
        if let Some(n) = view.lookup_symbol(ck) {
            let rp = view.file_path(n.file_id).ok_or_else(|| {
                HarvestError::InconsistentViewReference(format!(
                    "node {} returned orphaned file_id {}",
                    n.canonical_key, n.file_id.0
                ))
            })?;
            if !collector.in_scope(&rp) {
                missing_out_of_scope += 1;
            } else if shadowed_paths.contains(&rp) && !delta_paths.contains(&rp) {
                missing_absent_or_shadowed += 1;
            } else {
                ck_raw += 1;
                distinct_resolved_pinned_files.insert(rp.clone());
                collector.record_hit(
                    rp,
                    Some(n.file_id),
                    HarvestChannel::CanonicalKey,
                    Some(n),
                    None,
                    None,
                    None,
                )?;
            }
        } else {
            missing_absent_or_shadowed += 1;
        }
    }

    // Channel 1: FilePath
    let mut fp_raw = 0usize;
    for fp in &file_paths {
        let fid = view.file_id(fp);
        let exists = fid.is_some() || view.file_capability(fp).is_some();
        if !collector.in_scope(fp) {
            if exists {
                missing_out_of_scope += 1;
            } else {
                missing_absent_or_shadowed += 1;
            }
        } else if shadowed_paths.contains(fp) && !delta_paths.contains(fp) {
            missing_absent_or_shadowed += 1;
        } else if exists {
            fp_raw += 1;
            distinct_resolved_pinned_files.insert(fp.clone());
            let sym = view.representative_symbol_in_file(fp);
            collector.record_hit(fp.clone(), fid, HarvestChannel::FilePath, sym, None, None, None)?;
        } else {
            missing_absent_or_shadowed += 1;
        }
    }

    // Channel 2: ShortNameExact
    let mut sn_raw = 0usize;
    let mut sn_sat = false;
    let sn_unavail = !short_names.is_empty()
        && view_caps.short_name_lookup == CapabilitySupport::Unsupported;
    if !sn_unavail {
        for name in &short_names {
            let hits = view.lookup_symbols_by_name(name, raw_cap);
            if raw_cap > 0 && hits.len() >= raw_cap {
                sn_sat = true;
                collector.upstream_channel_saturated = true;
            }
            for n in hits {
                let rp = view.file_path(n.file_id).ok_or_else(|| {
                    HarvestError::InconsistentViewReference(format!(
                        "short_name hit {} has missing file_id {}",
                        n.canonical_key, n.file_id.0
                    ))
                })?;
                sn_raw += 1;
                collector.record_hit(
                    rp,
                    Some(n.file_id),
                    HarvestChannel::ShortNameExact,
                    Some(n),
                    None,
                    None,
                    None,
                )?;
            }
        }
    }

    // Channel 3: ShortNamePrefix
    let mut sp_raw = 0usize;
    let mut sp_sat = false;
    let sp_unavail = !symbol_prefixes.is_empty()
        && view_caps.prefix_lookup == CapabilitySupport::Unsupported;
    if !sp_unavail {
        for pfx in &symbol_prefixes {
            let hits = view.lookup_symbols_by_prefix(pfx, raw_cap);
            if raw_cap > 0 && hits.len() >= raw_cap {
                sp_sat = true;
                collector.upstream_channel_saturated = true;
            }
            for n in hits {
                let rp = view.file_path(n.file_id).ok_or_else(|| {
                    HarvestError::InconsistentViewReference(format!(
                        "prefix hit {} has missing file_id {}",
                        n.canonical_key, n.file_id.0
                    ))
                })?;
                sp_raw += 1;
                collector.record_hit(
                    rp,
                    Some(n.file_id),
                    HarvestChannel::ShortNamePrefix,
                    Some(n),
                    None,
                    None,
                    None,
                )?;
            }
        }
    }

    // Channel 4: PathPrefix
    let mut pp_raw = 0usize;
    let mut pp_sat = false;
    let pp_unavail = !path_prefixes.is_empty()
        && view_caps.file_enumeration == CapabilitySupport::Unsupported;
    if !pp_unavail {
        for pfx in &path_prefixes {
            let hits = view.files_with_prefix(pfx, raw_cap);
            if raw_cap > 0 && hits.len() >= raw_cap {
                pp_sat = true;
                collector.upstream_channel_saturated = true;
            }
            for rp in hits {
                let fid = view.file_id(&rp);
                pp_raw += 1;
                collector.record_hit(rp, fid, HarvestChannel::PathPrefix, None, None, None, None)?;
            }
        }
    }

    // Channels 5, 6 & 7: Partitioned Lexical Search
    let part_res = view.search_terms_partitioned(&search_terms, scope_norm.as_deref(), &policy.quota)?;
    if part_res.upstream_saturated_or_truncated {
        collector.upstream_channel_saturated = true;
    }
    for hit in &part_res.hits {
        let ch = match hit.partition {
            LexicalPartition::Delta => HarvestChannel::LexicalSearchDelta,
            LexicalPartition::Base => HarvestChannel::LexicalSearchBase,
            LexicalPartition::UnverifiedExternal => HarvestChannel::LexicalSearchUnverifiedExternal,
        };
        collector.record_hit(
            hit.rel_path.clone(),
            hit.file_id,
            ch,
            None,
            Some(hit.score),
            Some(hit.partition_local_rank),
            None,
        )?;
    }

    // Channels 8 & 9: Bounded Stored-Docstring Discovery (`OD-L3-LEX-RESOLVE`)
    let doc_cap = view.stored_docstring_capability();
    let doc_res = if !policy.docstring_policy.enabled {
        let mut r = priornoesis_graph::DocstringSearchResult::unsupported();
        r.capability_support = doc_cap;
        r.status = DocstringScanStatus::DisabledByPolicy;
        r
    } else if search_terms.is_empty() {
        let mut r = priornoesis_graph::DocstringSearchResult::unsupported();
        r.capability_support = doc_cap;
        r.status = if doc_cap == CapabilitySupport::Unsupported {
            DocstringScanStatus::UnsupportedCapability
        } else {
            DocstringScanStatus::NotRequested
        };
        r
    } else {
        view.search_stored_docstrings(
            &search_terms,
            scope_norm.as_deref(),
            &policy.docstring_policy.limits,
        )?
    };
    if matches!(
        doc_res.status,
        DocstringScanStatus::BudgetLimited | DocstringScanStatus::PossiblySaturated
    ) {
        collector.upstream_channel_saturated = true;
    }
    for dhit in &doc_res.hits {
        let ch = match dhit.partition {
            DocstringPartition::Delta => HarvestChannel::StoredDocstringDelta,
            DocstringPartition::Base => HarvestChannel::StoredDocstringBase,
        };
        let ev = DocstringEvidenceRecord {
            partition: dhit.partition,
            matched_term_count: dhit.matched_term_count,
            matched_node_count: dhit.matched_node_count,
            matched_terms: dhit.matched_terms.clone(),
        };
        if !dhit.matched_symbols.is_empty() {
            let mut attached_first = false;
            for ds in &dhit.matched_symbols {
                let gsym = GraphNodeRef {
                    id: ds.node_id,
                    file_id: dhit.file_id,
                    canonical_key: ds.canonical_key.clone(),
                    name: ds.name.clone(),
                    kind: ds.kind.clone(),
                    start_line: ds.start_line,
                    end_line: ds.end_line,
                };
                collector.record_hit(
                    dhit.rel_path.clone(),
                    Some(dhit.file_id),
                    ch,
                    Some(gsym),
                    None,
                    None,
                    if !attached_first {
                        attached_first = true;
                        Some(ev.clone())
                    } else {
                        None
                    },
                )?;
            }
        } else {
            collector.record_hit(
                dhit.rel_path.clone(),
                Some(dhit.file_id),
                ch,
                None,
                None,
                None,
                Some(ev),
            )?;
        }
    }

    let L3Collector {
        by_file,
        channel_counts,
        total_raw_matches,
        upstream_channel_saturated,
        ..
    } = collector;

    let mut ranked: Vec<L3FileAccumulator> = by_file.into_values().collect();
    ranked.sort_by(compare_l3_accumulators);
    let deduplicated_count = ranked.len();

    // Exact Stage-1 `wide_limit` truncation with Pinned precedence & independent lexical floors (`ER-L3-03`)
    let mut pinned = Vec::new();
    let mut non_pinned = Vec::new();
    for item in ranked {
        if c2_tier_for_channels(&item.channels) <= 1 {
            pinned.push(item);
        } else {
            non_pinned.push(item);
        }
    }
    let resolved_pinned_identities = pinned.len();
    if resolved_pinned_identities < distinct_resolved_pinned_files.len() {
        return Err(HarvestError::BudgetExceeded {
            resource: "max_unique_files_considered",
            actual: distinct_resolved_pinned_files.len(),
            limit: budgets.max_unique_files_considered,
        });
    }
    if resolved_pinned_identities > budgets.wide_limit {
        return Err(HarvestError::PinnedIdentityExceedsWideLimit {
            resolved: resolved_pinned_identities,
            wide_limit: budgets.wide_limit,
        });
    }

    let total_delta_lex_eligible = pinned
        .iter()
        .chain(non_pinned.iter())
        .filter(|a| a.channels.contains(&HarvestChannel::LexicalSearchDelta))
        .count();
    let total_base_lex_eligible = pinned
        .iter()
        .chain(non_pinned.iter())
        .filter(|a| a.channels.contains(&HarvestChannel::LexicalSearchBase))
        .count();

    let mut partition_floor_reduced_by_pinned_precedence = false;
    let survivors: Vec<L3FileAccumulator> = if deduplicated_count <= budgets.wide_limit {
        let mut all = pinned;
        all.extend(non_pinned);
        all.sort_by(compare_l3_accumulators);
        all
    } else {
        let rem_cap = budgets.wide_limit - resolved_pinned_identities;
        let p_d_lex = pinned
            .iter()
            .filter(|a| a.channels.contains(&HarvestChannel::LexicalSearchDelta))
            .count();
        let p_b_lex = pinned
            .iter()
            .filter(|a| a.channels.contains(&HarvestChannel::LexicalSearchBase))
            .count();

        let avail_d_indices: Vec<usize> = non_pinned
            .iter()
            .enumerate()
            .filter_map(|(idx, a)| {
                a.channels
                    .contains(&HarvestChannel::LexicalSearchDelta)
                    .then_some(idx)
            })
            .collect();
        let avail_b_indices: Vec<usize> = non_pinned
            .iter()
            .enumerate()
            .filter_map(|(idx, a)| {
                a.channels
                    .contains(&HarvestChannel::LexicalSearchBase)
                    .then_some(idx)
            })
            .collect();

        let need_d = policy
            .quota
            .min_delta_quota
            .saturating_sub(p_d_lex)
            .min(avail_d_indices.len());
        let need_b = policy
            .quota
            .min_base_quota
            .saturating_sub(p_b_lex)
            .min(avail_b_indices.len());

        let (res_d, res_b) = if need_d + need_b <= rem_cap {
            (need_d, need_b)
        } else {
            partition_floor_reduced_by_pinned_precedence = true;
            if rem_cap == 0 {
                (0, 0)
            } else if rem_cap == 1 {
                let d_unrep = p_d_lex == 0 && need_d > 0;
                let b_unrep = p_b_lex == 0 && need_b > 0;
                if d_unrep && !b_unrep {
                    (1, 0)
                } else if b_unrep && !d_unrep {
                    (0, 1)
                } else if need_d > 0 {
                    (1, 0)
                } else {
                    (0, 1)
                }
            } else {
                let seed_d = usize::from(need_d > 0);
                let seed_b = usize::from(need_b > 0);
                let rem_after_seed = rem_cap - seed_d - seed_b;
                let add_d = (need_d - seed_d).min(rem_after_seed);
                let add_b = (need_b - seed_b).min(rem_after_seed - add_d);
                (seed_d + add_d, seed_b + add_b)
            }
        };

        let mut selected = vec![false; non_pinned.len()];
        for &idx in avail_d_indices.iter().take(res_d) {
            selected[idx] = true;
        }
        for &idx in avail_b_indices.iter().take(res_b) {
            selected[idx] = true;
        }
        let mut rem_fill = rem_cap.saturating_sub(res_d + res_b);
        for sel in &mut selected {
            if rem_fill == 0 {
                break;
            }
            if !*sel {
                *sel = true;
                rem_fill -= 1;
            }
        }

        let mut out = Vec::with_capacity(budgets.wide_limit);
        out.extend(pinned);
        for (idx, item) in non_pinned.into_iter().enumerate() {
            if selected[idx] {
                out.push(item);
            }
        }
        out.sort_by(compare_l3_accumulators);
        out
    };

    let truncated_count = deduplicated_count.saturating_sub(survivors.len());
    let surviving_delta_lex = survivors
        .iter()
        .filter(|a| a.channels.contains(&HarvestChannel::LexicalSearchDelta))
        .count();
    let surviving_base_lex = survivors
        .iter()
        .filter(|a| a.channels.contains(&HarvestChannel::LexicalSearchBase))
        .count();
    let dropped_delta_wide = total_delta_lex_eligible.saturating_sub(surviving_delta_lex);
    let dropped_base_wide = total_base_lex_eligible.saturating_sub(surviving_base_lex);

    let comm_names = view.community_names();
    let view_gen_id = view.generation_id();
    let view_source_rev = view.source_revision().map(str::to_string);
    let comparability_note = if is_unverified_ext {
        "UnverifiedExternalView attribution: external lexical scores carry UnverifiedExternalScore comparability and external candidates carry UnverifiedExternal source because backing dirty/base partitions are unverified."
            .to_string()
    } else {
        "Partitioned L3 retrieval: DeltaOverlayBm25Local scores and BaseSnapshotBm25 scores are incomparable; Stage 2 C2 uses partition_local_rank and channel evidence."
            .to_string()
    };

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

    let mut candidates = Vec::with_capacity(survivors.len());
    let mut partition_local_ranks = BTreeMap::new();
    let mut docstring_evidence = BTreeMap::new();
    let mut partial_parse_in_admitted = false;

    for acc in survivors {
        let channels: Vec<HarvestChannel> = acc.channels.into_iter().collect();
        let best_channel = *channels.first().expect("non-empty channel set");
        let matched_symbols: Vec<MatchedSymbol> = acc.symbols_by_ck.into_values().collect();
        let file_capability = view.file_capability(&acc.rel_path);
        if let Some(ref fc) = file_capability {
            if fc.parse_status != "ok" || fc.unresolved_references > 0 {
                partial_parse_in_admitted = true;
            }
        }
        let unresolved_items = view.unresolved_items_in_file(&acc.rel_path);
        let community = if matches!(view_caps.communities, CapabilitySupport::Supported) {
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
        let doc_bytes = acc
            .docstring_evidence
            .as_ref()
            .map_or(0, DocstringEvidenceRecord::stage1_byte_charge);
        est_bytes = est_bytes.saturating_add(
            acc.rel_path.len()
                + view_gen_id.len()
                + sym_bytes
                + fc_bytes
                + comm_bytes
                + doc_bytes
                + 128,
        );
        if est_bytes > budgets.max_result_dto_estimated_bytes {
            return Err(HarvestError::BudgetExceeded {
                resource: "max_result_dto_estimated_bytes",
                actual: est_bytes,
                limit: budgets.max_result_dto_estimated_bytes,
            });
        }

        if let Some(rank) = acc.partition_local_rank {
            partition_local_ranks.insert(acc.rel_path.clone(), rank);
        }
        if let Some(dev) = acc.docstring_evidence {
            docstring_evidence.insert(acc.rel_path.clone(), dev);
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

    let trivial_exact_identity_eligible = req.query.trim().is_empty()
        && req.search_terms.is_empty()
        && short_names.is_empty()
        && symbol_prefixes.is_empty()
        && path_prefixes.is_empty()
        && requested_pinned_identities > 0
        && missing_absent_or_shadowed == 0
        && missing_out_of_scope == 0
        && candidates.iter().all(|c| {
            matches!(
                c.best_channel,
                HarvestChannel::CanonicalKey | HarvestChannel::FilePath
            )
        });

    let mut unsupported_capabilities = Vec::new();
    if view_caps.node_by_id == CapabilitySupport::Unsupported {
        unsupported_capabilities.push("node_by_id");
    }
    if view_caps.file_enumeration == CapabilitySupport::Unsupported {
        unsupported_capabilities.push("file_enumeration");
    }
    if view_caps.short_name_lookup == CapabilitySupport::Unsupported {
        unsupported_capabilities.push("short_name_lookup");
    }
    if view_caps.prefix_lookup == CapabilitySupport::Unsupported {
        unsupported_capabilities.push("prefix_lookup");
    }
    if view_caps.ast_fp_prefilter == CapabilitySupport::Unsupported {
        unsupported_capabilities.push("ast_fp_prefilter");
    }
    if view_caps.unresolved_items == CapabilitySupport::Unsupported {
        unsupported_capabilities.push("unresolved_items");
    }
    if view_caps.communities == CapabilitySupport::Unsupported {
        unsupported_capabilities.push("communities");
    }
    if view_caps.source_revision == CapabilitySupport::Unsupported {
        unsupported_capabilities.push("source_revision");
    }
    if doc_cap == CapabilitySupport::Unsupported {
        unsupported_capabilities.push("stored_docstring_discovery");
    }

    let core_capability_unavailable = sn_unavail
        || sp_unavail
        || pp_unavail
        || view_caps.node_by_id == CapabilitySupport::Unsupported
        || view_caps.file_enumeration == CapabilitySupport::Unsupported;
    let capability_unavailable =
        core_capability_unavailable || (policy.docstring_policy.enabled && doc_cap == CapabilitySupport::Unsupported);
    let optional_metadata_unavailable = view_caps.communities == CapabilitySupport::Unsupported
        || view_caps.unresolved_items == CapabilitySupport::Unsupported
        || view_caps.source_revision == CapabilitySupport::Unsupported
        || view_caps.ast_fp_prefilter == CapabilitySupport::Unsupported;

    let vocabulary_scope = if is_unverified_ext {
        RetrievalVocabularyScope::UnverifiedExternalVocabulary
    } else if policy.docstring_policy.enabled && doc_cap == CapabilitySupport::Supported {
        RetrievalVocabularyScope::IndexedPathSymbolAndBoundedStoredDocstrings
    } else {
        RetrievalVocabularyScope::IndexedPathAndSymbolTokensOnly
    };

    let partial_topology = !matches!(prov.topology_completeness, TopologyCompleteness::CompleteCleanSnapshot)
        || !prov.unsupported_or_rejected_dirty_paths.is_empty();
    let partial_parse_or_topology = partial_topology || partial_parse_in_admitted;

    let provenance_trunc = part_res.upstream_truncated
        || doc_res.truncated_file_candidates > 0
        || doc_res.limit_hit.is_some();
    let hit_cap_sat = upstream_channel_saturated
        || sn_sat
        || sp_sat
        || pp_sat
        || part_res.upstream_saturated_or_truncated
        || matches!(
            doc_res.status,
            DocstringScanStatus::BudgetLimited | DocstringScanStatus::PossiblySaturated
        );
    let downstream_truncated = truncated_count > 0;
    let proven_truncated = provenance_trunc || downstream_truncated;

    let channel_coverage = vec![
        ChannelCoverageRecord {
            channel: HarvestChannel::CanonicalKey,
            execution_state: if canonical_keys.is_empty() {
                ChannelExecutionState::NotRequested
            } else if ck_raw == 0 {
                ChannelExecutionState::ExecutedNoEligibleMatches
            } else {
                ChannelExecutionState::ExecutedLimitedVocabularyComplete
            },
            executed: !canonical_keys.is_empty(),
            raw_matched_count: ck_raw,
            cap_limit: None,
            exact_eligible_total: None,
            proven_truncated_at_cap: false,
            hit_cap_possibly_saturated: false,
            scope_filter_applied_post_fetch: false,
        },
        ChannelCoverageRecord {
            channel: HarvestChannel::FilePath,
            execution_state: if file_paths.is_empty() {
                ChannelExecutionState::NotRequested
            } else if fp_raw == 0 {
                ChannelExecutionState::ExecutedNoEligibleMatches
            } else {
                ChannelExecutionState::ExecutedLimitedVocabularyComplete
            },
            executed: !file_paths.is_empty(),
            raw_matched_count: fp_raw,
            cap_limit: None,
            exact_eligible_total: None,
            proven_truncated_at_cap: false,
            hit_cap_possibly_saturated: false,
            scope_filter_applied_post_fetch: false,
        },
        ChannelCoverageRecord {
            channel: HarvestChannel::ShortNameExact,
            execution_state: if short_names.is_empty() {
                ChannelExecutionState::NotRequested
            } else if sn_unavail {
                ChannelExecutionState::RequestedButUnavailable
            } else if sn_sat {
                ChannelExecutionState::ExecutedSaturatedOrTruncated
            } else if sn_raw == 0 {
                ChannelExecutionState::ExecutedNoEligibleMatches
            } else {
                ChannelExecutionState::ExecutedLimitedVocabularyComplete
            },
            executed: !short_names.is_empty() && !sn_unavail,
            raw_matched_count: sn_raw,
            cap_limit: Some(raw_cap),
            exact_eligible_total: None,
            proven_truncated_at_cap: false,
            hit_cap_possibly_saturated: sn_sat,
            scope_filter_applied_post_fetch: false,
        },
        ChannelCoverageRecord {
            channel: HarvestChannel::ShortNamePrefix,
            execution_state: if symbol_prefixes.is_empty() {
                ChannelExecutionState::NotRequested
            } else if sp_unavail {
                ChannelExecutionState::RequestedButUnavailable
            } else if sp_sat {
                ChannelExecutionState::ExecutedSaturatedOrTruncated
            } else if sp_raw == 0 {
                ChannelExecutionState::ExecutedNoEligibleMatches
            } else {
                ChannelExecutionState::ExecutedLimitedVocabularyComplete
            },
            executed: !symbol_prefixes.is_empty() && !sp_unavail,
            raw_matched_count: sp_raw,
            cap_limit: Some(raw_cap),
            exact_eligible_total: None,
            proven_truncated_at_cap: false,
            hit_cap_possibly_saturated: sp_sat,
            scope_filter_applied_post_fetch: false,
        },
        ChannelCoverageRecord {
            channel: HarvestChannel::PathPrefix,
            execution_state: if path_prefixes.is_empty() {
                ChannelExecutionState::NotRequested
            } else if pp_unavail {
                ChannelExecutionState::RequestedButUnavailable
            } else if pp_sat {
                ChannelExecutionState::ExecutedSaturatedOrTruncated
            } else if pp_raw == 0 {
                ChannelExecutionState::ExecutedNoEligibleMatches
            } else {
                ChannelExecutionState::ExecutedLimitedVocabularyComplete
            },
            executed: !path_prefixes.is_empty() && !pp_unavail,
            raw_matched_count: pp_raw,
            cap_limit: Some(raw_cap),
            exact_eligible_total: None,
            proven_truncated_at_cap: false,
            hit_cap_possibly_saturated: pp_sat,
            scope_filter_applied_post_fetch: false,
        },
        ChannelCoverageRecord {
            channel: HarvestChannel::LexicalSearchBase,
            execution_state: if search_terms.is_empty() {
                ChannelExecutionState::NotRequested
            } else if part_res.upstream_saturated_or_truncated {
                ChannelExecutionState::ExecutedSaturatedOrTruncated
            } else if part_res.hits.is_empty() {
                ChannelExecutionState::ExecutedNoEligibleMatches
            } else {
                ChannelExecutionState::ExecutedLimitedVocabularyComplete
            },
            executed: !search_terms.is_empty(),
            raw_matched_count: part_res.hits.len(),
            cap_limit: Some(policy.quota.total_limit),
            exact_eligible_total: None,
            proven_truncated_at_cap: part_res.upstream_truncated,
            hit_cap_possibly_saturated: part_res.upstream_saturated_or_truncated,
            scope_filter_applied_post_fetch: part_res.scope_filter_applied_post_fetch,
        },
    ];

    let mut completeness = RetrievalCompleteness {
        summary: RetrievalSummaryStatus::CompleteWithinObservedScope,
        vocabulary_scope,
        core_capability_unavailable,
        capability_unavailable,
        optional_metadata_unavailable,
        unsupported_capabilities,
        unverified_external: is_unverified_ext || part_res.unverified_external,
        upstream_saturated_or_truncated: hit_cap_sat || provenance_trunc,
        hit_cap_possibly_saturated: hit_cap_sat,
        proven_truncated,
        downstream_truncated,
        partial_parse_or_topology,
        partial_parse_observed_in_admitted_candidates: partial_parse_in_admitted,
        scope_filter_applied_post_fetch: part_res.scope_filter_applied_post_fetch,
        partition_floor_reduced_by_pinned_precedence,
        exhaustive_repository_source_search: false,
        empty_is_not_proof_of_absence: false,
        empty_is_not_proof_of_source_absence: false,
        empty_is_not_proof_of_indexed_absence: false,
        channel_coverage,
        delta_partition: PartitionCoverageRecord::from_graph(
            &part_res.delta_coverage,
            dropped_delta_wide,
        ),
        base_partition: PartitionCoverageRecord::from_graph(
            &part_res.base_coverage,
            dropped_base_wide,
        ),
        docstring_coverage: DocstringCoverageRecord {
            status: doc_res.status,
            limit_hit: doc_res.limit_hit,
            nodes_inspected: doc_res.nodes_inspected,
            non_empty_docstrings_inspected: doc_res.non_empty_docstrings_inspected,
            docstring_bytes_inspected: doc_res.docstring_bytes_inspected,
            per_node_truncations: doc_res.per_node_truncations,
            raw_matches_observed: doc_res.raw_matches_observed,
            matching_files_observed: doc_res.matching_files_observed,
            truncated_file_candidates: doc_res.truncated_file_candidates,
        },
        documented_limitations: L3_DOCUMENTED_LIMITATIONS.to_vec(),
    };
    reconcile_completeness_for_final_count(&mut completeness, candidates.len(), false);

    let raw_dto = HarvestResult {
        view_generation_id: view_gen_id.to_string(),
        source_revision: view_source_rev,
        provenance: prov.clone(),
        candidates,
        diagnostics: HarvestDiagnostics {
            total_raw_matches,
            deduplicated_count,
            truncated_count,
            upstream_channel_saturated: hit_cap_sat,
            exhaustive_global_top_k_guaranteed: !hit_cap_sat && truncated_count == 0,
            channel_counts,
            capabilities: view_caps,
            topology_completeness: prov.topology_completeness.clone(),
            provenance_authority: prov.authority,
            freshness_state_kind: prov.freshness_state_kind,
            search_score_comparability_note: comparability_note,
        },
    };

    Ok(HarvestStage1Raw {
        record: PartitionedHarvestRecord {
            partition_local_ranks,
            docstring_evidence,
            requested_short_names: short_names,
            normalized_query: req.query.clone(),
            requested_pinned_identities,
            missing_absent_or_shadowed,
            missing_out_of_scope,
            trivial_exact_identity_eligible,
            partition_floor_reduced_by_pinned_precedence,
        },
        raw_dto,
        completeness,
    })
}

/// Verified Stage 1 partitioned harvester from `&Stage0Session` (`ER-L3-01`).
pub fn harvest_verified_from_session<'s>(
    session: &'s Stage0Session,
    req: &HarvestRequest,
    policy: &HarvestL3Policy,
) -> Result<VerifiedHarvest<'s>, HarvestError> {
    let handle = session.harvest_handle()?;
    harvest_verified_with_handle_inner(Some(session as *const Stage0Session as usize), handle, req, policy)
}

/// Verified Stage 1 partitioned harvester consuming `HarvestViewHandle` by value (`ER-L3-01`).
/// Rejects `ValidatedImmutableSnapshot` and `UnverifiedExternalView` fail-closed.
pub fn harvest_verified_with_handle<'s>(
    handle: HarvestViewHandle<'s>,
    req: &HarvestRequest,
    policy: &HarvestL3Policy,
) -> Result<VerifiedHarvest<'s>, HarvestError> {
    harvest_verified_with_handle_inner(None, handle, req, policy)
}

fn harvest_verified_with_handle_inner<'s>(
    session_ptr: Option<usize>,
    handle: HarvestViewHandle<'s>,
    req: &HarvestRequest,
    policy: &HarvestL3Policy,
) -> Result<VerifiedHarvest<'s>, HarvestError> {
    let found_auth = handle.summary().authority;
    if found_auth != HarvestProvenanceAuthority::VerifiedStage0Session {
        return Err(HarvestError::NonSessionAuthorityRejected { found: found_auth });
    }
    let view_data_ptr = (handle.view() as *const dyn GraphIndexView as *const ()) as usize;
    let raw = execute_l3_stage1_harvest(handle.view(), handle.summary(), req, policy)?;
    Ok(VerifiedHarvest {
        session_ptr,
        view_data_ptr,
        handle,
        _seal: VerifiedSessionSeal(()),
        partitioned_result: raw.record,
        raw_dto: raw.raw_dto,
        completeness: raw.completeness,
    })
}

/// Explicitly isolated unverified/external Stage-1 evaluator for synthetic test doubles (`ER-L3-01`).
pub fn evaluate_unverified_external_harvest(
    handle: &HarvestViewHandle<'_>,
    req: &HarvestRequest,
    policy: &HarvestL3Policy,
) -> Result<crate::rank::UnverifiedSyntheticRankInput, HarvestError> {
    let raw = execute_l3_stage1_harvest(handle.view(), handle.summary(), req, policy)?;
    let rank_cands = raw
        .raw_dto
        .candidates
        .into_iter()
        .map(|c| {
            let local_rank = raw.record.partition_local_ranks.get(&c.rel_path).copied();
            let doc_ev = raw.record.docstring_evidence.get(&c.rel_path).cloned();
            crate::rank::UnverifiedSyntheticRankCandidate {
                rel_path: c.rel_path,
                file_id: c.file_id,
                view_generation_id: c.view_generation_id,
                source: c.source,
                best_channel: Some(c.best_channel),
                channels: c.channels,
                matched_symbols: c.matched_symbols,
                lexical_score: c.lexical_score,
                partition_local_rank: local_rank,
                docstring_evidence: doc_ev,
                file_capability: c.file_capability,
                unresolved_items: c.unresolved_items,
                community: c.community,
            }
        })
        .collect();
    Ok(crate::rank::UnverifiedSyntheticRankInput {
        view_generation_id: raw.raw_dto.view_generation_id,
        normalized_query: raw.record.normalized_query,
        requested_short_names: raw.record.requested_short_names,
        requested_pinned_identities: raw.record.requested_pinned_identities,
        missing_absent_or_shadowed: raw.record.missing_absent_or_shadowed,
        missing_out_of_scope: raw.record.missing_out_of_scope,
        trivial_exact_identity_eligible: raw.record.trivial_exact_identity_eligible,
        candidates: rank_cands,
        completeness: Some(raw.completeness),
        simulated_provenance_authority: None,
    })
}
