use priornoesis_graph::{
    AggregateImpactBudgetState, BasePlusDeltaView, BoundedEdgeQueryBudgets, CapabilitySupport,
    CommunityPeerEntry, CommunityPeerScope, CommunityPeerStatus, CommunityPeersResult,
    CommunityProvenance, Confidence, EdgeDirection, FileCommunityWithProvenance,
    FileUnresolvedItems, GraphIndexView, GraphNodeRef, ImpactCompletenessStatus, MmapCsrView,
    OrderingScope, OwnedCsrView, RationaleProvenanceEntry, RelationKind,
    UnresolvedItemsUnavailableReason, DEFAULT_MAX_COMMUNITY_FILE_RECORDS_INSPECTED,
    DEFAULT_MAX_COMMUNITY_PEERS_PER_SEED, DEFAULT_MAX_COMMUNITY_PEERS_TOTAL,
    HARD_MAX_COMMUNITY_FILE_RECORDS_INSPECTED,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub const MIN_IMPACT_SEED_FILES: usize = 1;
pub const DEFAULT_IMPACT_SEED_FILES: usize = 12;
pub const HARD_MAX_IMPACT_SEED_FILES: usize = 32;

pub const MIN_IMPACT_SEED_NODES_PER_FILE: usize = 1;
pub const DEFAULT_IMPACT_SEED_NODES_PER_FILE: usize = 8;
pub const HARD_MAX_IMPACT_SEED_NODES_PER_FILE: usize = 32;

pub const MIN_IMPACT_EDGES_PER_SEED_PER_DIRECTION: usize = 0;
pub const DEFAULT_IMPACT_EDGES_PER_SEED_PER_DIRECTION: usize = 32;
pub const HARD_MAX_IMPACT_EDGES_PER_SEED_PER_DIRECTION: usize = 128;

pub const MIN_IMPACT_RAW_EDGE_RECORDS_PER_CALL: usize = 0;
pub const DEFAULT_IMPACT_RAW_EDGE_RECORDS_PER_CALL: usize = 512;
pub const HARD_MAX_IMPACT_RAW_EDGE_RECORDS_PER_CALL: usize = 2_048;

pub const MIN_IMPACT_AGGREGATE_RAW_EDGE_RECORDS: usize = 64;
pub const DEFAULT_IMPACT_AGGREGATE_RAW_EDGE_RECORDS: usize = 2_048;
pub const HARD_MAX_IMPACT_AGGREGATE_RAW_EDGE_RECORDS: usize = 8_192;

pub const MIN_TOTAL_IMPACT_RELATIONS: usize = 0;
pub const DEFAULT_TOTAL_IMPACT_RELATIONS: usize = 128;
pub const HARD_MAX_TOTAL_IMPACT_RELATIONS: usize = 512;

pub const MIN_PEER_METADATA_LOOKUPS: usize = 0;
pub const DEFAULT_PEER_METADATA_LOOKUPS: usize = 256;
pub const HARD_MAX_PEER_METADATA_LOOKUPS: usize = 1_024;

pub const MIN_IMPACT_INTERMEDIATE_BYTES: usize = 1_024;
pub const DEFAULT_IMPACT_INTERMEDIATE_BYTES: usize = 262_144;
pub const HARD_MAX_IMPACT_INTERMEDIATE_BYTES: usize = 1_048_576;

pub const MIN_HISTORICAL_BASE_RELATIONS: usize = 0;
pub const DEFAULT_HISTORICAL_BASE_RELATIONS: usize = 64;
pub const HARD_MAX_HISTORICAL_BASE_RELATIONS: usize = 256;

pub const MIN_IMPACT_DTO_BYTES: usize = 256;
pub const DEFAULT_IMPACT_DTO_BYTES: usize = 131_072;
pub const HARD_MAX_IMPACT_DTO_BYTES: usize = 524_288;

pub const IMPACT_RECURSIVE_TRAVERSAL_HOPS_MAX: usize = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactPolicy {
    pub max_seed_files: usize,
    pub max_seed_nodes_per_file: usize,
    pub max_edges_per_seed_per_direction: usize,
    pub max_raw_edge_records_inspected_per_call: usize,
    pub max_aggregate_raw_edge_records_inspected: usize,
    pub max_total_impact_relations: usize,
    pub max_peer_metadata_lookups: usize,
    pub max_impact_intermediate_bytes: usize,
    pub max_historical_base_relations: usize,
    pub max_impact_dto_bytes: usize,
    pub include_historical_base_for_shadowed: bool,
}

impl Default for ImpactPolicy {
    fn default() -> Self {
        Self {
            max_seed_files: DEFAULT_IMPACT_SEED_FILES,
            max_seed_nodes_per_file: DEFAULT_IMPACT_SEED_NODES_PER_FILE,
            max_edges_per_seed_per_direction: DEFAULT_IMPACT_EDGES_PER_SEED_PER_DIRECTION,
            max_raw_edge_records_inspected_per_call: DEFAULT_IMPACT_RAW_EDGE_RECORDS_PER_CALL,
            max_aggregate_raw_edge_records_inspected: DEFAULT_IMPACT_AGGREGATE_RAW_EDGE_RECORDS,
            max_total_impact_relations: DEFAULT_TOTAL_IMPACT_RELATIONS,
            max_peer_metadata_lookups: DEFAULT_PEER_METADATA_LOOKUPS,
            max_impact_intermediate_bytes: DEFAULT_IMPACT_INTERMEDIATE_BYTES,
            max_historical_base_relations: DEFAULT_HISTORICAL_BASE_RELATIONS,
            max_impact_dto_bytes: DEFAULT_IMPACT_DTO_BYTES,
            include_historical_base_for_shadowed: false,
        }
    }
}

impl ImpactPolicy {
    pub fn validate(&self) -> Result<(), ImpactError> {
        let checks = [
            (
                "max_seed_files",
                self.max_seed_files,
                MIN_IMPACT_SEED_FILES,
                HARD_MAX_IMPACT_SEED_FILES,
            ),
            (
                "max_seed_nodes_per_file",
                self.max_seed_nodes_per_file,
                MIN_IMPACT_SEED_NODES_PER_FILE,
                HARD_MAX_IMPACT_SEED_NODES_PER_FILE,
            ),
            (
                "max_edges_per_seed_per_direction",
                self.max_edges_per_seed_per_direction,
                MIN_IMPACT_EDGES_PER_SEED_PER_DIRECTION,
                HARD_MAX_IMPACT_EDGES_PER_SEED_PER_DIRECTION,
            ),
            (
                "max_raw_edge_records_inspected_per_call",
                self.max_raw_edge_records_inspected_per_call,
                MIN_IMPACT_RAW_EDGE_RECORDS_PER_CALL,
                HARD_MAX_IMPACT_RAW_EDGE_RECORDS_PER_CALL,
            ),
            (
                "max_aggregate_raw_edge_records_inspected",
                self.max_aggregate_raw_edge_records_inspected,
                MIN_IMPACT_AGGREGATE_RAW_EDGE_RECORDS,
                HARD_MAX_IMPACT_AGGREGATE_RAW_EDGE_RECORDS,
            ),
            (
                "max_total_impact_relations",
                self.max_total_impact_relations,
                MIN_TOTAL_IMPACT_RELATIONS,
                HARD_MAX_TOTAL_IMPACT_RELATIONS,
            ),
            (
                "max_peer_metadata_lookups",
                self.max_peer_metadata_lookups,
                MIN_PEER_METADATA_LOOKUPS,
                HARD_MAX_PEER_METADATA_LOOKUPS,
            ),
            (
                "max_impact_intermediate_bytes",
                self.max_impact_intermediate_bytes,
                MIN_IMPACT_INTERMEDIATE_BYTES,
                HARD_MAX_IMPACT_INTERMEDIATE_BYTES,
            ),
            (
                "max_historical_base_relations",
                self.max_historical_base_relations,
                MIN_HISTORICAL_BASE_RELATIONS,
                HARD_MAX_HISTORICAL_BASE_RELATIONS,
            ),
            (
                "max_impact_dto_bytes",
                self.max_impact_dto_bytes,
                MIN_IMPACT_DTO_BYTES,
                HARD_MAX_IMPACT_DTO_BYTES,
            ),
        ];
        for (resource, actual, min, hard_max) in checks {
            if actual < min {
                return Err(ImpactError::InvalidBudget {
                    resource,
                    actual,
                    min,
                    hard_max,
                });
            }
            if actual > hard_max {
                return Err(ImpactError::InvalidBudget {
                    resource,
                    actual,
                    min,
                    hard_max,
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ImpactError {
    #[error(
        "impact budget '{resource}' invalid: actual {actual} outside allowed domain [{min}, {hard_max}]"
    )]
    InvalidBudget {
        resource: &'static str,
        actual: usize,
        min: usize,
        hard_max: usize,
    },
    #[error("impact intermediate/DTO budget '{resource}' exceeded: actual {actual} > limit {limit}")]
    BudgetExceeded {
        resource: &'static str,
        actual: usize,
        limit: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactDirection {
    Outgoing,
    Incoming,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactRelationProvenance {
    CurrentEffectiveView,
    HistoricalBaseEraOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactRelation {
    pub direction: ImpactDirection,
    pub src_canonical_key: String,
    pub dst_canonical_key: String,
    pub peer_rel_path: String,
    pub peer_name: String,
    pub peer_kind: String,
    pub relation: RelationKind,
    pub confidence: Confidence,
    pub source_line: u32,
    pub site_count: usize,
    pub provenance: ImpactRelationProvenance,
}

pub fn impact_relation_logical_bytes(r: &ImpactRelation) -> usize {
    72usize
        .saturating_add(r.src_canonical_key.len())
        .saturating_add(r.dst_canonical_key.len())
        .saturating_add(r.peer_rel_path.len())
        .saturating_add(r.peer_name.len())
        .saturating_add(r.peer_kind.len())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum ImpactUnresolvedReason {
    NotPersistedInSnapshotFormat { format_version: u32 },
    FileNotIndexed,
    UnsupportedByView,
}

impl ImpactUnresolvedReason {
    pub fn as_tag(&self) -> &'static str {
        match self {
            Self::NotPersistedInSnapshotFormat { .. } => "NotPersistedInSnapshotFormat",
            Self::FileNotIndexed => "FileNotIndexed",
            Self::UnsupportedByView => "UnsupportedByView",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SeedUnresolvedSummary {
    KnownZero,
    KnownNonzero {
        known_count: usize,
        details_unavailable_reason: ImpactUnresolvedReason,
    },
    Unavailable {
        details_unavailable_reason: ImpactUnresolvedReason,
    },
}

impl SeedUnresolvedSummary {
    pub fn reason_tag_bytes(&self) -> usize {
        match self {
            Self::KnownZero => 0,
            Self::KnownNonzero {
                details_unavailable_reason,
                ..
            }
            | Self::Unavailable {
                details_unavailable_reason,
            } => details_unavailable_reason.as_tag().len(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactSeed {
    pub rel_path: String,
    pub seed_canonical_key: String,
    pub seed_name: String,
    pub seed_kind: String,
    pub unresolved_summary: SeedUnresolvedSummary,
    pub fabricated_unresolved_items_count: usize,
}

pub fn impact_seed_logical_bytes(s: &ImpactSeed) -> usize {
    64usize
        .saturating_add(s.rel_path.len())
        .saturating_add(s.seed_canonical_key.len())
        .saturating_add(s.seed_name.len())
        .saturating_add(s.seed_kind.len())
        .saturating_add(s.unresolved_summary.reason_tag_bytes())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalBaseSeedRef {
    pub base_snapshot_generation_id: String,
    pub base_payload_blake3_hex: String,
    pub canonical_key: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoricalBaseLookupStatus {
    Found,
    EmptyHistoricalSeedNotInBase,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalBaseImpactReport {
    pub provenance: ImpactRelationProvenance,
    pub base_snapshot_generation_id: String,
    pub base_payload_blake3_hex: String,
    pub seed_canonical_key: String,
    pub lookup_status: HistoricalBaseLookupStatus,
    pub relations: Vec<ImpactRelation>,
    pub community_id: Option<u32>,
    pub counted_in_current_impact: bool,
    pub excluded_from_current_impact: bool,
    pub excluded_from_shortlist_ranking: bool,
    pub truncated_by_budget: bool,
}

pub fn historical_report_logical_bytes(h: &HistoricalBaseImpactReport) -> usize {
    let mut total: usize = 96usize
        .saturating_add(h.base_snapshot_generation_id.len())
        .saturating_add(h.base_payload_blake3_hex.len())
        .saturating_add(h.seed_canonical_key.len());
    for r in &h.relations {
        total = total.saturating_add(impact_relation_logical_bytes(r));
    }
    total
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactDiagnostics {
    pub completeness_status: ImpactCompletenessStatus,
    pub statuses_observed: Vec<ImpactCompletenessStatus>,
    pub ordering_scope: OrderingScope,
    pub incoming_may_miss_unresolved_external_callers: bool,
    pub empty_is_not_proof_of_source_absence: bool,
    pub aggregate_budget_reset_per_seed: bool,
    pub raw_edge_records_inspected: usize,
    pub remaining_aggregate_raw_budget: usize,
    pub peer_metadata_lookups: usize,
    pub shadowed_records_filtered: usize,
    pub truncated_by_budget: bool,
    pub intermediate_logical_bytes_used: usize,
    pub dto_logical_bytes: usize,
    pub recursive_traversal_hops_max: usize,
    pub notes: Vec<String>,
}

pub fn impact_diagnostics_logical_bytes(d: &ImpactDiagnostics) -> usize {
    let mut total: usize = 96usize.saturating_add(d.statuses_observed.len().saturating_mul(4));
    for note in &d.notes {
        total = total.saturating_add(note.len());
    }
    total
}

pub const DEFAULT_MAX_LINKED_TESTS: usize = 32;
pub const HARD_MAX_LINKED_TESTS: usize = 64;
pub const DEFAULT_MAX_RATIONALE_PROVENANCE_ENTRIES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkedTestEvidenceKind {
    GraphIncomingCallerTestFile,
    GraphIncomingTestSymbol,
    ShortlistSeedTestFile,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedTestEntry {
    pub rel_path: String,
    pub symbol_name: Option<String>,
    pub evidence_kind: LinkedTestEvidenceKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedCommunityBinding {
    pub rel_path: String,
    pub community_id: u32,
    pub community_name: Option<String>,
    pub provenance: CommunityProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtyCommunityRationaleSummary {
    pub seed_communities: Vec<(String, Option<FileCommunityWithProvenance>)>,
    pub peers: Vec<CommunityPeersResult>,
    pub rationale_entries: Vec<RationaleProvenanceEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L4ImpactResult {
    pub seeds: Vec<ImpactSeed>,
    pub outgoing_relations: Vec<ImpactRelation>,
    pub incoming_relations: Vec<ImpactRelation>,
    pub historical_base_reports: Option<Vec<HistoricalBaseImpactReport>>,
    pub diagnostics: ImpactDiagnostics,
    #[serde(default)]
    pub seed_communities: Vec<SeedCommunityBinding>,
    #[serde(default)]
    pub community_peers: Vec<CommunityPeerEntry>,
    #[serde(default)]
    pub peer_status: Option<CommunityPeerStatus>,
    #[serde(default)]
    pub peer_file_records_inspected: usize,
    #[serde(default)]
    pub linked_tests: Vec<LinkedTestEntry>,
    #[serde(default)]
    pub rationale_provenance: Vec<RationaleProvenanceEntry>,
}

pub fn impact_result_logical_bytes(res: &L4ImpactResult) -> usize {
    let mut total = impact_diagnostics_logical_bytes(&res.diagnostics);
    for s in &res.seeds {
        total = total.saturating_add(impact_seed_logical_bytes(s));
    }
    for r in &res.outgoing_relations {
        total = total.saturating_add(impact_relation_logical_bytes(r));
    }
    for r in &res.incoming_relations {
        total = total.saturating_add(impact_relation_logical_bytes(r));
    }
    if let Some(ref hist) = res.historical_base_reports {
        for h in hist {
            total = total.saturating_add(historical_report_logical_bytes(h));
        }
    }
    for sc in &res.seed_communities {
        let cname_len = sc.community_name.as_ref().map_or(0, |s| s.len());
        total = total.saturating_add(40usize.saturating_add(sc.rel_path.len()).saturating_add(cname_len));
    }
    for p in &res.community_peers {
        total = total.saturating_add(48usize.saturating_add(p.rel_path.len()));
    }
    for t in &res.linked_tests {
        let sym_len = t.symbol_name.as_ref().map_or(0, |s| s.len());
        total = total.saturating_add(32usize.saturating_add(t.rel_path.len()).saturating_add(sym_len));
    }
    for rp in &res.rationale_provenance {
        total = total.saturating_add(
            64usize
                .saturating_add(rp.rel_path.len())
                .saturating_add(rp.canonical_key.len())
                .saturating_add(rp.symbol_name.len())
                .saturating_add(rp.symbol_kind.len())
                .saturating_add(rp.rationale_text.len()),
        );
    }
    total
}

pub(crate) enum HistoricalBaseContext<'a> {
    None,
    OverlayMmap(&'a BasePlusDeltaView<MmapCsrView, OwnedCsrView>),
    OverlayOwned(&'a BasePlusDeltaView<OwnedCsrView, OwnedCsrView>),
    External {
        base_view: &'a dyn GraphIndexView,
        base_payload_blake3_hex: &'a str,
    },
}

fn map_unresolved_summary(res: FileUnresolvedItems) -> SeedUnresolvedSummary {
    match res {
        FileUnresolvedItems::Available { items } => {
            if items.is_empty() {
                SeedUnresolvedSummary::KnownZero
            } else {
                SeedUnresolvedSummary::KnownNonzero {
                    known_count: items.len(),
                    details_unavailable_reason:
                        ImpactUnresolvedReason::NotPersistedInSnapshotFormat { format_version: 2 },
                }
            }
        }
        FileUnresolvedItems::Unavailable {
            known_count: Some(0),
            ..
        } => SeedUnresolvedSummary::KnownZero,
        FileUnresolvedItems::Unavailable {
            known_count: Some(n),
            reason,
        } => SeedUnresolvedSummary::KnownNonzero {
            known_count: n as usize,
            details_unavailable_reason: map_unresolved_reason(reason),
        },
        FileUnresolvedItems::Unavailable {
            known_count: None,
            reason,
        } => SeedUnresolvedSummary::Unavailable {
            details_unavailable_reason: map_unresolved_reason(reason),
        },
    }
}

fn map_unresolved_reason(reason: UnresolvedItemsUnavailableReason) -> ImpactUnresolvedReason {
    match reason {
        UnresolvedItemsUnavailableReason::NotPersistedInSnapshotFormat { format_version } => {
            ImpactUnresolvedReason::NotPersistedInSnapshotFormat { format_version }
        }
        UnresolvedItemsUnavailableReason::FileNotIndexed => ImpactUnresolvedReason::FileNotIndexed,
        UnresolvedItemsUnavailableReason::UnsupportedByView => {
            ImpactUnresolvedReason::UnsupportedByView
        }
    }
}

fn relation_rank(r: RelationKind) -> u8 {
    match r {
        RelationKind::Calls => 0,
        RelationKind::ImportsFrom => 1,
        RelationKind::Inherits => 2,
        RelationKind::References => 3,
        RelationKind::IndirectCall => 4,
        RelationKind::RationaleFor => 5,
    }
}

fn confidence_rank(c: Confidence) -> u8 {
    match c {
        Confidence::Extracted => 0,
        Confidence::Inferred => 1,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct EdgeDedupKey {
    direction: ImpactDirection,
    src: String,
    dst: String,
    relation: u8,
}

fn merge_completeness_status(
    statuses: &BTreeSet<ImpactCompletenessStatus>,
    is_external_unverified: bool,
    truncated_by_budget: bool,
    is_dirty_overlay: bool,
) -> ImpactCompletenessStatus {
    if is_external_unverified && statuses.contains(&ImpactCompletenessStatus::UnsupportedByView) {
        return ImpactCompletenessStatus::UnverifiedExternalView;
    }
    if statuses.contains(&ImpactCompletenessStatus::UnsupportedByView) {
        return ImpactCompletenessStatus::UnsupportedByView;
    }
    if is_external_unverified {
        return ImpactCompletenessStatus::UnverifiedExternalView;
    }
    let has_dirty = is_dirty_overlay
        || statuses.contains(&ImpactCompletenessStatus::PartialDirtyTopology)
        || statuses.contains(&ImpactCompletenessStatus::PartialDirtyAndBudgetLimited);
    let has_budget = truncated_by_budget
        || statuses.contains(&ImpactCompletenessStatus::BudgetLimitedEnumeration)
        || statuses.contains(&ImpactCompletenessStatus::PartialDirtyAndBudgetLimited);
    match (has_dirty, has_budget) {
        (true, true) => ImpactCompletenessStatus::PartialDirtyAndBudgetLimited,
        (true, false) => ImpactCompletenessStatus::PartialDirtyTopology,
        (false, true) => ImpactCompletenessStatus::BudgetLimitedEnumeration,
        (false, false) => ImpactCompletenessStatus::ObservedRelationsCompleteInSupportedView,
    }
}

fn select_seed_nodes(
    view: &dyn GraphIndexView,
    seed_files: &[String],
    explicit_seed_canonical_keys: &[String],
    policy: &ImpactPolicy,
    is_dirty_overlay: bool,
) -> (
    Vec<(String, GraphNodeRef)>,
    Vec<ImpactSeed>,
    bool,
) {
    let mut selected_nodes: Vec<(String, GraphNodeRef)> = Vec::new();
    let mut seed_records: Vec<ImpactSeed> = Vec::new();
    let mut seen_ck = BTreeSet::new();
    let mut truncated = false;

    if !explicit_seed_canonical_keys.is_empty() {
        let mut files_seen = BTreeSet::new();
        let mut nodes_per_file: BTreeMap<String, usize> = BTreeMap::new();
        for ck in explicit_seed_canonical_keys {
            if !seen_ck.insert(ck.clone()) {
                continue;
            }
            let Some(node) = view.lookup_symbol(ck) else {
                continue;
            };
            let rel_path = view
                .file_path(node.file_id)
                .unwrap_or_else(|| ck.split("::").next().unwrap_or_default().to_string());
            if !files_seen.contains(&rel_path) {
                if files_seen.len() >= policy.max_seed_files {
                    truncated = true;
                    break;
                }
                files_seen.insert(rel_path.clone());
            }
            let cnt = nodes_per_file.entry(rel_path.clone()).or_insert(0);
            if *cnt >= policy.max_seed_nodes_per_file {
                truncated = true;
                continue;
            }
            *cnt += 1;
            let unresolved_summary = map_unresolved_summary(view.unresolved_items_in_file(&rel_path));
            seed_records.push(ImpactSeed {
                rel_path: rel_path.clone(),
                seed_canonical_key: node.canonical_key.clone(),
                seed_name: node.name.clone(),
                seed_kind: node.kind.clone(),
                unresolved_summary,
                fabricated_unresolved_items_count: 0,
            });
            selected_nodes.push((rel_path, node));
        }
        return (selected_nodes, seed_records, truncated);
    }

    let capped_files = seed_files.len().min(policy.max_seed_files);
    if seed_files.len() > policy.max_seed_files {
        truncated = true;
    }
    for rel_path in seed_files.iter().take(capped_files) {
        let sym_res = view.symbols_in_file_bounded(rel_path, policy.max_seed_nodes_per_file);
        if sym_res.truncated {
            truncated = true;
        }
        let non_module: Vec<GraphNodeRef> = sym_res
            .symbols
            .into_iter()
            .filter(|n| n.kind != "module")
            .take(policy.max_seed_nodes_per_file)
            .collect();
        let unresolved_summary = map_unresolved_summary(view.unresolved_items_in_file(rel_path));
        if non_module.is_empty() && is_dirty_overlay {
            seed_records.push(ImpactSeed {
                rel_path: rel_path.clone(),
                seed_canonical_key: String::new(),
                seed_name: String::new(),
                seed_kind: String::new(),
                unresolved_summary,
                fabricated_unresolved_items_count: 0,
            });
            continue;
        }
        for node in non_module {
            if !seen_ck.insert(node.canonical_key.clone()) {
                continue;
            }
            seed_records.push(ImpactSeed {
                rel_path: rel_path.clone(),
                seed_canonical_key: node.canonical_key.clone(),
                seed_name: node.name.clone(),
                seed_kind: node.kind.clone(),
                unresolved_summary: unresolved_summary.clone(),
                fabricated_unresolved_items_count: 0,
            });
            selected_nodes.push((rel_path.clone(), node));
        }
    }

    (selected_nodes, seed_records, truncated)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_impact_1hop(
    view: &dyn GraphIndexView,
    seed_files: &[String],
    explicit_seed_canonical_keys: &[String],
    historical_seeds: &[HistoricalBaseSeedRef],
    historical_ctx: HistoricalBaseContext<'_>,
    policy: &ImpactPolicy,
    is_external_unverified: bool,
    is_dirty_overlay: bool,
    aggregate_override: Option<&mut AggregateImpactBudgetState>,
) -> Result<L4ImpactResult, ImpactError> {
    policy.validate()?;

    let mut local_aggregate =
        AggregateImpactBudgetState::new(policy.max_aggregate_raw_edge_records_inspected);
    let aggregate = aggregate_override.unwrap_or(&mut local_aggregate);

    let (selected_nodes, mut seeds, mut truncated_by_budget) = select_seed_nodes(
        view,
        seed_files,
        explicit_seed_canonical_keys,
        policy,
        is_dirty_overlay,
    );

    let mut statuses_set = BTreeSet::new();
    let mut notes = Vec::new();
    let mut peer_lookups_used: usize = 0;
    let mut shadowed_records_filtered: usize = 0;
    let mut intermediate_bytes: usize = 0;

    let mut node_cache: BTreeMap<u32, Option<(GraphNodeRef, String)>> = BTreeMap::new();
    let mut out_map: BTreeMap<EdgeDedupKey, ImpactRelation> = BTreeMap::new();
    let mut in_map: BTreeMap<EdgeDedupKey, ImpactRelation> = BTreeMap::new();

    if view.bounded_adjacency_capability() == CapabilitySupport::Unsupported {
        statuses_set.insert(ImpactCompletenessStatus::UnsupportedByView);
        notes.push("GraphIndexView bounded_adjacency_capability is Unsupported; impact skipped.".to_string());
    } else {
        let edge_budgets = BoundedEdgeQueryBudgets {
            max_edges_returned: policy.max_edges_per_seed_per_direction,
            max_raw_edge_records_inspected: policy.max_raw_edge_records_inspected_per_call,
        };

        'seed_loop: for (_seed_file, seed_node) in &selected_nodes {
            for (edge_dir, impact_dir) in [
                (EdgeDirection::Outgoing, ImpactDirection::Outgoing),
                (EdgeDirection::Incoming, ImpactDirection::Incoming),
            ] {
                if out_map.len().saturating_add(in_map.len()) >= policy.max_total_impact_relations
                    && policy.max_total_impact_relations > 0
                {
                    truncated_by_budget = true;
                    statuses_set.insert(ImpactCompletenessStatus::BudgetLimitedEnumeration);
                    break 'seed_loop;
                }

                let res = view.edges_bounded(seed_node.id, edge_dir, &edge_budgets, aggregate);
                statuses_set.insert(res.completeness_status);
                shadowed_records_filtered =
                    shadowed_records_filtered.saturating_add(res.shadowed_records_filtered);
                if res.truncated_by_raw_budget
                    || res.truncated_by_edge_limit
                    || res.ordering_scope == OrderingScope::BoundedObservedSubsetOnly
                {
                    truncated_by_budget = true;
                }
                if res.capability_support == CapabilitySupport::Unsupported {
                    statuses_set.insert(ImpactCompletenessStatus::UnsupportedByView);
                    continue;
                }

                for e in res.edges {
                    if out_map.len().saturating_add(in_map.len()) >= policy.max_total_impact_relations
                    {
                        truncated_by_budget = true;
                        statuses_set.insert(ImpactCompletenessStatus::BudgetLimitedEnumeration);
                        break 'seed_loop;
                    }
                    let peer_id = match impact_dir {
                        ImpactDirection::Outgoing => e.dst,
                        ImpactDirection::Incoming => e.src,
                    };
                    let peer_info = if let Some(cached) = node_cache.get(&peer_id.0) {
                        cached.clone()
                    } else {
                        if peer_lookups_used >= policy.max_peer_metadata_lookups {
                            truncated_by_budget = true;
                            statuses_set.insert(ImpactCompletenessStatus::BudgetLimitedEnumeration);
                            break 'seed_loop;
                        }
                        peer_lookups_used = peer_lookups_used.saturating_add(1);
                        let resolved = view.node_by_id(peer_id).map(|n| {
                            let rp = view
                                .file_path(n.file_id)
                                .unwrap_or_else(|| "<unknown>".to_string());
                            (n, rp)
                        });
                        node_cache.insert(peer_id.0, resolved.clone());
                        resolved
                    };
                    let Some((peer_node, peer_rel_path)) = peer_info else {
                        continue;
                    };

                    let (src_ck, dst_ck) = match impact_dir {
                        ImpactDirection::Outgoing => (
                            seed_node.canonical_key.clone(),
                            peer_node.canonical_key.clone(),
                        ),
                        ImpactDirection::Incoming => (
                            peer_node.canonical_key.clone(),
                            seed_node.canonical_key.clone(),
                        ),
                    };

                    let rel = ImpactRelation {
                        direction: impact_dir,
                        src_canonical_key: src_ck.clone(),
                        dst_canonical_key: dst_ck.clone(),
                        peer_rel_path,
                        peer_name: peer_node.name.clone(),
                        peer_kind: peer_node.kind.clone(),
                        relation: e.relation,
                        confidence: e.confidence,
                        source_line: e.source_line,
                        site_count: e.site_count,
                        provenance: ImpactRelationProvenance::CurrentEffectiveView,
                    };

                    let rel_bytes = impact_relation_logical_bytes(&rel);
                    if intermediate_bytes.saturating_add(rel_bytes)
                        > policy.max_impact_intermediate_bytes
                    {
                        truncated_by_budget = true;
                        statuses_set.insert(ImpactCompletenessStatus::BudgetLimitedEnumeration);
                        break 'seed_loop;
                    }
                    intermediate_bytes = intermediate_bytes.saturating_add(rel_bytes);

                    let dkey = EdgeDedupKey {
                        direction: impact_dir,
                        src: src_ck,
                        dst: dst_ck,
                        relation: relation_rank(e.relation),
                    };
                    let target_map = match impact_dir {
                        ImpactDirection::Outgoing => &mut out_map,
                        ImpactDirection::Incoming => &mut in_map,
                    };
                    match target_map.get_mut(&dkey) {
                        Some(existing) => {
                            if confidence_rank(rel.confidence)
                                < confidence_rank(existing.confidence)
                                || (confidence_rank(rel.confidence)
                                    == confidence_rank(existing.confidence)
                                    && rel.source_line < existing.source_line)
                            {
                                *existing = rel;
                            }
                        }
                        None => {
                            target_map.insert(dkey, rel);
                        }
                    }
                }
            }
        }
    }

    let mut outgoing_relations: Vec<ImpactRelation> = out_map.into_values().collect();
    let mut incoming_relations: Vec<ImpactRelation> = in_map.into_values().collect();

    let cmp_rel = |a: &ImpactRelation, b: &ImpactRelation| {
        relation_rank(a.relation)
            .cmp(&relation_rank(b.relation))
            .then_with(|| confidence_rank(a.confidence).cmp(&confidence_rank(b.confidence)))
            .then_with(|| {
                let peer_a = match a.direction {
                    ImpactDirection::Outgoing => &a.dst_canonical_key,
                    ImpactDirection::Incoming => &a.src_canonical_key,
                };
                let peer_b = match b.direction {
                    ImpactDirection::Outgoing => &b.dst_canonical_key,
                    ImpactDirection::Incoming => &b.src_canonical_key,
                };
                peer_a.cmp(peer_b)
            })
            .then_with(|| a.source_line.cmp(&b.source_line))
    };
    outgoing_relations.sort_by(cmp_rel);
    incoming_relations.sort_by(cmp_rel);

    let historical_base_reports = if policy.include_historical_base_for_shadowed {
        Some(compute_historical_base_reports(
            historical_seeds,
            historical_ctx,
            policy,
            &mut peer_lookups_used,
        ))
    } else {
        None
    };

    if is_dirty_overlay {
        statuses_set.insert(ImpactCompletenessStatus::PartialDirtyTopology);
    }
    if statuses_set.is_empty() {
        statuses_set.insert(ImpactCompletenessStatus::ObservedRelationsCompleteInSupportedView);
    }
    let completeness_status = merge_completeness_status(
        &statuses_set,
        is_external_unverified,
        truncated_by_budget,
        is_dirty_overlay,
    );
    let ordering_scope = if truncated_by_budget
        || statuses_set.contains(&ImpactCompletenessStatus::UnsupportedByView)
        || statuses_set.contains(&ImpactCompletenessStatus::BudgetLimitedEnumeration)
        || statuses_set.contains(&ImpactCompletenessStatus::PartialDirtyAndBudgetLimited)
    {
        OrderingScope::BoundedObservedSubsetOnly
    } else {
        OrderingScope::CompleteObservedOrder
    };

    let seed_communities = collect_bounded_seed_communities(view, seed_files);
    let (community_peers, peer_status, peer_file_records_inspected) =
        collect_bounded_community_peers_for_seeds(view, seed_files);
    let linked_tests = classify_bounded_linked_tests(&incoming_relations, seed_files);
    let rationale_provenance = collect_bounded_rationale_provenance(view, seed_files);

    let statuses_observed: Vec<ImpactCompletenessStatus> = statuses_set.into_iter().collect();
    let mut result = L4ImpactResult {
        seeds: Vec::new(),
        outgoing_relations,
        incoming_relations,
        historical_base_reports,
        diagnostics: ImpactDiagnostics {
            completeness_status,
            statuses_observed,
            ordering_scope,
            incoming_may_miss_unresolved_external_callers: true,
            empty_is_not_proof_of_source_absence: true,
            aggregate_budget_reset_per_seed: false,
            raw_edge_records_inspected: aggregate.total_raw_edge_records_inspected,
            remaining_aggregate_raw_budget: aggregate.remaining(),
            peer_metadata_lookups: peer_lookups_used,
            shadowed_records_filtered,
            truncated_by_budget,
            intermediate_logical_bytes_used: intermediate_bytes,
            dto_logical_bytes: 0,
            recursive_traversal_hops_max: IMPACT_RECURSIVE_TRAVERSAL_HOPS_MAX,
            notes,
        },
        seed_communities,
        community_peers,
        peer_status,
        peer_file_records_inspected,
        linked_tests,
        rationale_provenance,
    };
    std::mem::swap(&mut result.seeds, &mut seeds);

    enforce_impact_dto_budget(&mut result, policy)?;
    Ok(result)
}

fn compute_historical_base_reports(
    historical_seeds: &[HistoricalBaseSeedRef],
    historical_ctx: HistoricalBaseContext<'_>,
    policy: &ImpactPolicy,
    peer_lookups_used: &mut usize,
) -> Vec<HistoricalBaseImpactReport> {
    let (base_view, actual_base_gen, actual_base_payload_hex): (
        Option<&dyn GraphIndexView>,
        Option<&str>,
        Option<&str>,
    ) = match historical_ctx {
        HistoricalBaseContext::None => (None, None, None),
        HistoricalBaseContext::OverlayMmap(v) => (
            Some(v.base_view()),
            Some(v.base_view().generation_id()),
            Some(v.base_payload_binding_hex()),
        ),
        HistoricalBaseContext::OverlayOwned(v) => (
            Some(v.base_view()),
            Some(v.base_view().generation_id()),
            Some(v.base_payload_binding_hex()),
        ),
        HistoricalBaseContext::External {
            base_view,
            base_payload_blake3_hex,
        } => (
            Some(base_view),
            Some(base_view.generation_id()),
            Some(base_payload_blake3_hex),
        ),
    };

    let mut reports = Vec::with_capacity(historical_seeds.len());
    for href in historical_seeds {
        let mut hist_relations = Vec::new();
        let mut hist_truncated = false;
        let mut lookup_status = HistoricalBaseLookupStatus::EmptyHistoricalSeedNotInBase;

        if let Some(bv) = base_view {
            let gen_ok = href.base_snapshot_generation_id.is_empty()
                || actual_base_gen.is_some_and(|g| g == href.base_snapshot_generation_id);
            let pay_ok = href.base_payload_blake3_hex.is_empty()
                || actual_base_payload_hex.is_some_and(|p| p == href.base_payload_blake3_hex);
            if gen_ok && pay_ok {
                if let Some(base_node) = bv.lookup_symbol(&href.canonical_key) {
                    lookup_status = HistoricalBaseLookupStatus::Found;
                    let mut hist_agg = AggregateImpactBudgetState::new(
                        policy.max_aggregate_raw_edge_records_inspected,
                    );
                    let edge_budgets = BoundedEdgeQueryBudgets {
                        max_edges_returned: policy.max_historical_base_relations,
                        max_raw_edge_records_inspected: policy
                            .max_raw_edge_records_inspected_per_call,
                    };
                    let mut seen = BTreeSet::new();
                    for (edge_dir, impact_dir) in [
                        (EdgeDirection::Outgoing, ImpactDirection::Outgoing),
                        (EdgeDirection::Incoming, ImpactDirection::Incoming),
                    ] {
                        if hist_relations.len() >= policy.max_historical_base_relations {
                            hist_truncated = true;
                            break;
                        }
                        let res =
                            bv.edges_bounded(base_node.id, edge_dir, &edge_budgets, &mut hist_agg);
                        if res.truncated_by_edge_limit || res.truncated_by_raw_budget {
                            hist_truncated = true;
                        }
                        for e in res.edges {
                            if hist_relations.len() >= policy.max_historical_base_relations {
                                hist_truncated = true;
                                break;
                            }
                            if *peer_lookups_used >= policy.max_peer_metadata_lookups {
                                hist_truncated = true;
                                break;
                            }
                            *peer_lookups_used = peer_lookups_used.saturating_add(1);
                            let peer_id = match impact_dir {
                                ImpactDirection::Outgoing => e.dst,
                                ImpactDirection::Incoming => e.src,
                            };
                            let Some(peer_node) = bv.node_by_id(peer_id) else {
                                continue;
                            };
                            let peer_rel_path = bv
                                .file_path(peer_node.file_id)
                                .unwrap_or_else(|| "<unknown>".to_string());
                            let (src_ck, dst_ck) = match impact_dir {
                                ImpactDirection::Outgoing => (
                                    base_node.canonical_key.clone(),
                                    peer_node.canonical_key.clone(),
                                ),
                                ImpactDirection::Incoming => (
                                    peer_node.canonical_key.clone(),
                                    base_node.canonical_key.clone(),
                                ),
                            };
                            let dkey = EdgeDedupKey {
                                direction: impact_dir,
                                src: src_ck.clone(),
                                dst: dst_ck.clone(),
                                relation: relation_rank(e.relation),
                            };
                            if seen.insert(dkey) {
                                hist_relations.push(ImpactRelation {
                                    direction: impact_dir,
                                    src_canonical_key: src_ck,
                                    dst_canonical_key: dst_ck,
                                    peer_rel_path,
                                    peer_name: peer_node.name,
                                    peer_kind: peer_node.kind,
                                    relation: e.relation,
                                    confidence: e.confidence,
                                    source_line: e.source_line,
                                    site_count: e.site_count,
                                    provenance: ImpactRelationProvenance::HistoricalBaseEraOnly,
                                });
                            }
                        }
                    }
                }
            }
        }

        reports.push(HistoricalBaseImpactReport {
            provenance: ImpactRelationProvenance::HistoricalBaseEraOnly,
            base_snapshot_generation_id: actual_base_gen
                .unwrap_or(&href.base_snapshot_generation_id)
                .to_string(),
            base_payload_blake3_hex: actual_base_payload_hex
                .unwrap_or(&href.base_payload_blake3_hex)
                .to_string(),
            seed_canonical_key: href.canonical_key.clone(),
            lookup_status,
            relations: hist_relations,
            community_id: None,
            counted_in_current_impact: false,
            excluded_from_current_impact: true,
            excluded_from_shortlist_ranking: true,
            truncated_by_budget: hist_truncated,
        });
    }
    reports
}

pub(crate) fn enforce_impact_dto_budget(
    result: &mut L4ImpactResult,
    policy: &ImpactPolicy,
) -> Result<(), ImpactError> {
    enforce_impact_cap(result, policy.max_impact_dto_bytes, "max_impact_dto_bytes")
}

pub(crate) fn enforce_impact_cap(
    result: &mut L4ImpactResult,
    limit: usize,
    resource_name: &'static str,
) -> Result<(), ImpactError> {
    let mut trimmed = false;
    while impact_result_logical_bytes(result) > limit {
        if !result.rationale_provenance.is_empty() {
            result.rationale_provenance.pop();
            trimmed = true;
            continue;
        }
        if !result.community_peers.is_empty() {
            result.community_peers.pop();
            if result.peer_status == Some(CommunityPeerStatus::Supported) {
                result.peer_status = Some(CommunityPeerStatus::Truncated);
            }
            trimmed = true;
            continue;
        }
        if !result.linked_tests.is_empty() {
            result.linked_tests.pop();
            trimmed = true;
            continue;
        }
        if !result.seed_communities.is_empty() {
            result.seed_communities.pop();
            trimmed = true;
            continue;
        }
        if let Some(ref mut hist) = result.historical_base_reports {
            if let Some(last_hist) = hist.iter_mut().rev().find(|h| !h.relations.is_empty()) {
                last_hist.relations.pop();
                last_hist.truncated_by_budget = true;
                trimmed = true;
                continue;
            }
            if !hist.is_empty() {
                hist.pop();
                trimmed = true;
                continue;
            }
        }
        if !result.incoming_relations.is_empty() {
            result.incoming_relations.pop();
            trimmed = true;
            continue;
        }
        if !result.outgoing_relations.is_empty() {
            result.outgoing_relations.pop();
            trimmed = true;
            continue;
        }
        if !result.diagnostics.notes.is_empty() {
            result.diagnostics.notes.pop();
            trimmed = true;
            continue;
        }
        if !result.seeds.is_empty() {
            result.seeds.pop();
            trimmed = true;
            continue;
        }
        let actual = impact_result_logical_bytes(result);
        return Err(ImpactError::BudgetExceeded {
            resource: resource_name,
            actual,
            limit,
        });
    }
    if trimmed {
        result.diagnostics.truncated_by_budget = true;
        result.diagnostics.ordering_scope = OrderingScope::BoundedObservedSubsetOnly;
        if !result
            .diagnostics
            .statuses_observed
            .contains(&ImpactCompletenessStatus::BudgetLimitedEnumeration)
        {
            result
                .diagnostics
                .statuses_observed
                .push(ImpactCompletenessStatus::BudgetLimitedEnumeration);
        }
        let set: BTreeSet<ImpactCompletenessStatus> =
            result.diagnostics.statuses_observed.iter().copied().collect();
        let is_ext = matches!(
            result.diagnostics.completeness_status,
            ImpactCompletenessStatus::UnverifiedExternalView
        );
        let is_dirty = matches!(
            result.diagnostics.completeness_status,
            ImpactCompletenessStatus::PartialDirtyTopology
                | ImpactCompletenessStatus::PartialDirtyAndBudgetLimited
        );
        result.diagnostics.completeness_status =
            merge_completeness_status(&set, is_ext, true, is_dirty);
    }
    result.diagnostics.dto_logical_bytes = impact_result_logical_bytes(result);
    Ok(())
}

pub fn analyze_impact_on_view(
    view: &dyn GraphIndexView,
    seed_files: &[String],
    explicit_seed_canonical_keys: &[String],
    historical_seeds: &[HistoricalBaseSeedRef],
    policy: &ImpactPolicy,
    aggregate: Option<&mut AggregateImpactBudgetState>,
) -> Result<L4ImpactResult, ImpactError> {
    compute_impact_1hop(
        view,
        seed_files,
        explicit_seed_canonical_keys,
        historical_seeds,
        HistoricalBaseContext::None,
        policy,
        false,
        false,
        aggregate,
    )
}

pub fn analyze_impact_on_overlay<B: GraphIndexView + 'static, D: GraphIndexView + 'static>(
    overlay: &BasePlusDeltaView<B, D>,
    seed_files: &[String],
    explicit_seed_canonical_keys: &[String],
    historical_seeds: &[HistoricalBaseSeedRef],
    policy: &ImpactPolicy,
    aggregate: Option<&mut AggregateImpactBudgetState>,
) -> Result<L4ImpactResult, ImpactError> {
    compute_impact_1hop(
        overlay,
        seed_files,
        explicit_seed_canonical_keys,
        historical_seeds,
        HistoricalBaseContext::External {
            base_view: overlay.base_view(),
            base_payload_blake3_hex: overlay.base_payload_binding_hex(),
        },
        policy,
        false,
        overlay.is_dirty_overlay(),
        aggregate,
    )
}

fn is_test_like_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.starts_with("tests/")
        || lower.starts_with("test/")
        || lower.contains("/tests/")
        || lower.contains("/test/")
        || lower.contains("_test.")
        || lower.contains(".test.")
        || lower.contains("test_")
        || lower.contains("_spec.")
        || lower.contains(".spec.")
}

fn is_test_like_symbol(sym_name: &str) -> bool {
    let lower = sym_name.to_ascii_lowercase();
    lower.starts_with("test_") || lower.contains("_test")
}

fn collect_bounded_seed_communities(
    view: &dyn GraphIndexView,
    seed_files: &[String],
) -> Vec<SeedCommunityBinding> {
    let mut out = Vec::new();
    let mut seen_files = BTreeSet::new();
    for sf in seed_files.iter().take(DEFAULT_IMPACT_SEED_FILES) {
        if !seen_files.insert(sf.clone()) {
            continue;
        }
        if let Some(meta) = view.file_community_with_provenance(sf) {
            out.push(SeedCommunityBinding {
                rel_path: sf.clone(),
                community_id: meta.community_id,
                community_name: meta.community_name,
                provenance: meta.provenance,
            });
        }
    }
    out
}

fn collect_bounded_community_peers_for_seeds(
    view: &dyn GraphIndexView,
    seed_files: &[String],
) -> (Vec<CommunityPeerEntry>, Option<CommunityPeerStatus>, usize) {
    let seed_set: BTreeSet<&str> = seed_files.iter().map(String::as_str).collect();
    let mut by_path: BTreeMap<String, CommunityPeerEntry> = BTreeMap::new();
    let mut overall_status: Option<CommunityPeerStatus> = None;
    let mut total_inspected: usize = 0;
    let mut remaining_inspected_budget = HARD_MAX_COMMUNITY_FILE_RECORDS_INSPECTED;

    for sf in seed_files.iter().take(DEFAULT_IMPACT_SEED_FILES) {
        if by_path.len() >= DEFAULT_MAX_COMMUNITY_PEERS_TOTAL
            && matches!(overall_status, Some(CommunityPeerStatus::Truncated))
        {
            break;
        }
        let per_call_inspected =
            DEFAULT_MAX_COMMUNITY_FILE_RECORDS_INSPECTED.min(remaining_inspected_budget);
        if per_call_inspected == 0 {
            if overall_status.is_some() {
                overall_status = Some(CommunityPeerStatus::Truncated);
            }
            break;
        }
        let res = view.community_peers_bounded(
            sf,
            &CommunityPeerScope::SameCommunityAll,
            DEFAULT_MAX_COMMUNITY_PEERS_PER_SEED,
            per_call_inspected,
        );
        total_inspected = total_inspected.saturating_add(res.file_records_inspected);
        remaining_inspected_budget =
            remaining_inspected_budget.saturating_sub(res.file_records_inspected);
        overall_status = Some(match (overall_status, res.status) {
            (None, s) => s,
            (Some(CommunityPeerStatus::Truncated), _) | (_, CommunityPeerStatus::Truncated) => {
                CommunityPeerStatus::Truncated
            }
            (Some(CommunityPeerStatus::Supported), _) | (_, CommunityPeerStatus::Supported) => {
                CommunityPeerStatus::Supported
            }
            (Some(CommunityPeerStatus::Empty), _) | (_, CommunityPeerStatus::Empty) => {
                CommunityPeerStatus::Empty
            }
            (Some(CommunityPeerStatus::Unknown), _) | (_, CommunityPeerStatus::Unknown) => {
                CommunityPeerStatus::Unknown
            }
            (Some(CommunityPeerStatus::Unsupported), CommunityPeerStatus::Unsupported) => {
                CommunityPeerStatus::Unsupported
            }
        });
        for p in res.peers {
            if seed_set.contains(p.rel_path.as_str()) {
                continue;
            }
            let current_len = by_path.len();
            match by_path.entry(p.rel_path.clone()) {
                std::collections::btree_map::Entry::Occupied(_) => {}
                std::collections::btree_map::Entry::Vacant(slot) => {
                    if current_len >= DEFAULT_MAX_COMMUNITY_PEERS_TOTAL {
                        overall_status = Some(CommunityPeerStatus::Truncated);
                        break;
                    }
                    slot.insert(p);
                }
            }
        }
    }

    let peers: Vec<CommunityPeerEntry> = by_path.into_values().collect();
    (peers, overall_status, total_inspected)
}

fn classify_bounded_linked_tests(
    incoming_relations: &[ImpactRelation],
    seed_files: &[String],
) -> Vec<LinkedTestEntry> {
    let mut dedup: BTreeMap<(String, Option<String>, LinkedTestEvidenceKind), LinkedTestEntry> =
        BTreeMap::new();
    for rel in incoming_relations {
        let path_is_test = is_test_like_path(&rel.peer_rel_path);
        let sym_is_test = is_test_like_symbol(&rel.peer_name);
        if path_is_test || sym_is_test {
            let evidence_kind = if sym_is_test && !path_is_test {
                LinkedTestEvidenceKind::GraphIncomingTestSymbol
            } else {
                LinkedTestEvidenceKind::GraphIncomingCallerTestFile
            };
            let sym = if rel.peer_name.is_empty() {
                None
            } else {
                Some(rel.peer_name.clone())
            };
            dedup
                .entry((rel.peer_rel_path.clone(), sym.clone(), evidence_kind))
                .or_insert(LinkedTestEntry {
                    rel_path: rel.peer_rel_path.clone(),
                    symbol_name: sym,
                    evidence_kind,
                });
        }
    }
    for sf in seed_files {
        if is_test_like_path(sf) {
            dedup
                .entry((
                    sf.clone(),
                    None,
                    LinkedTestEvidenceKind::ShortlistSeedTestFile,
                ))
                .or_insert(LinkedTestEntry {
                    rel_path: sf.clone(),
                    symbol_name: None,
                    evidence_kind: LinkedTestEvidenceKind::ShortlistSeedTestFile,
                });
        }
    }
    let mut out: Vec<LinkedTestEntry> = dedup.into_values().collect();
    if out.len() > DEFAULT_MAX_LINKED_TESTS {
        out.truncate(DEFAULT_MAX_LINKED_TESTS);
    }
    out
}

fn collect_bounded_rationale_provenance(
    view: &dyn GraphIndexView,
    seed_files: &[String],
) -> Vec<RationaleProvenanceEntry> {
    let mut out = Vec::new();
    let mut seen_files = BTreeSet::new();
    for sf in seed_files.iter().take(DEFAULT_IMPACT_SEED_FILES) {
        if !seen_files.insert(sf.clone()) {
            continue;
        }
        for entry in view.file_rationale_with_provenance(sf) {
            out.push(entry);
            if out.len() >= DEFAULT_MAX_RATIONALE_PROVENANCE_ENTRIES {
                return out;
            }
        }
    }
    out
}

/// Bounded read-only Stage-3 helper over `GraphIndexView` returning seed communities with provenance,
/// bounded community peers, and live-buffer verified rationale provenance (`L6-A3`).
pub fn analyze_dirty_community_and_rationale_on_view(
    view: &dyn GraphIndexView,
    seed_files: &[String],
    scope: &CommunityPeerScope,
    max_peers_per_seed: usize,
    max_file_records_inspected: usize,
) -> DirtyCommunityRationaleSummary {
    let mut seed_communities = Vec::new();
    let mut peers = Vec::new();
    let mut rationale_entries = Vec::new();
    let mut seen = BTreeSet::new();
    for sf in seed_files.iter().take(DEFAULT_IMPACT_SEED_FILES) {
        if !seen.insert(sf.clone()) {
            continue;
        }
        seed_communities.push((sf.clone(), view.file_community_with_provenance(sf)));
        peers.push(view.community_peers_bounded(
            sf,
            scope,
            max_peers_per_seed,
            max_file_records_inspected,
        ));
        for rp in view.file_rationale_with_provenance(sf) {
            if rationale_entries.len() < DEFAULT_MAX_RATIONALE_PROVENANCE_ENTRIES {
                rationale_entries.push(rp);
            }
        }
    }
    DirtyCommunityRationaleSummary {
        seed_communities,
        peers,
        rationale_entries,
    }
}
