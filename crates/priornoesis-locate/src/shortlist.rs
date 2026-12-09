use crate::freshness::{HarvestViewHandle, Stage0Session};
use crate::harvest::{
    harvest_verified_from_session, reconcile_completeness_for_final_count, DocstringEvidenceRecord,
    DocstringCoverageRecord, HarvestError, HarvestL3Policy, HarvestRequest, HarvestChannel,
    PartitionCoverageRecord, RetrievalCompleteness, RetrievalSummaryStatus,
    RetrievalVocabularyScope, VerifiedSessionSeal, L3_DOCUMENTED_LIMITATIONS,
};
use crate::judge::{
    judge_verified, JudgeError, JudgmentDiagnostics, JudgmentPolicy, UnverifiedSyntheticJudged,
    VerifiedJudged,
};
use crate::rank::{
    check_session_matches_verified, rank_verified, RankError, RankPolicy, RankTier,
    RankedCandidate,
};
use priornoesis_graph::{
    CapabilitySupport, DocstringScanStatus, LexicalPartition, PartitionedSearchQuota,
};
use priornoesis_judgment::DecisionBackend;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub const DEFAULT_MIN_SHORTLIST: usize = 4;
pub const DEFAULT_MAX_SHORTLIST: usize = 12;
pub const HARD_MAX_SHORTLIST: usize = 64;
pub const DEFAULT_CONTEXT_BYTE_BUDGET: usize = 32_768;
pub const MIN_CONTEXT_BYTE_BUDGET: usize = 128;
pub const HARD_MAX_CONTEXT_BYTE_BUDGET: usize = 262_144;
pub const DEFAULT_MAX_SYMBOLS_PER_SHORTLIST_CANDIDATE: usize = 8;
pub const HARD_MAX_SYMBOLS_PER_SHORTLIST_CANDIDATE: usize = 16;
pub const CANDIDATE_FIXED_OVERHEAD: usize = 64;
pub const MAX_TIE_GROUP_EXPANSION: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShortlistPolicy {
    pub min_shortlist: usize,
    pub max_shortlist: usize,
    pub context_byte_budget: usize,
    pub max_symbols_per_shortlist_candidate: usize,
}

impl Default for ShortlistPolicy {
    fn default() -> Self {
        Self {
            min_shortlist: DEFAULT_MIN_SHORTLIST,
            max_shortlist: DEFAULT_MAX_SHORTLIST,
            context_byte_budget: DEFAULT_CONTEXT_BYTE_BUDGET,
            max_symbols_per_shortlist_candidate: DEFAULT_MAX_SYMBOLS_PER_SHORTLIST_CANDIDATE,
        }
    }
}

impl ShortlistPolicy {
    pub fn validate(&self) -> Result<(), ShortlistError> {
        if self.min_shortlist < 1
            || self.min_shortlist > self.max_shortlist
            || self.max_shortlist > HARD_MAX_SHORTLIST
        {
            return Err(ShortlistError::InvalidShortlistBounds {
                min_shortlist: self.min_shortlist,
                max_shortlist: self.max_shortlist,
                hard_max: HARD_MAX_SHORTLIST,
            });
        }
        if self.context_byte_budget < MIN_CONTEXT_BYTE_BUDGET
            || self.context_byte_budget > HARD_MAX_CONTEXT_BYTE_BUDGET
        {
            return Err(ShortlistError::BudgetExceeded {
                resource: "context_byte_budget",
                actual: self.context_byte_budget,
                limit: HARD_MAX_CONTEXT_BYTE_BUDGET,
            });
        }
        if self.max_symbols_per_shortlist_candidate > HARD_MAX_SYMBOLS_PER_SHORTLIST_CANDIDATE {
            return Err(ShortlistError::BudgetExceeded {
                resource: "max_symbols_per_shortlist_candidate",
                actual: self.max_symbols_per_shortlist_candidate,
                limit: HARD_MAX_SYMBOLS_PER_SHORTLIST_CANDIDATE,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OmittedReason {
    MaxShortlistReached,
    ContextByteBudgetExhausted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OmittedPartitionRecord {
    pub partition: LexicalPartition,
    pub reason: OmittedReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShortlistExpansionReason {
    EmptyCandidatePool,
    TrivialExactIdentityShortCircuit,
    AmbiguousShortNameCollision,
    LexicalTopRankTieGroup,
    MultiPartitionRepresentation,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ShortlistCandidate {
    pub rel_path: String,
    pub file_id: Option<priornoesis_graph::FileId>,
    pub view_generation_id: String,
    pub source: crate::CandidateSource,
    pub tier: RankTier,
    pub identity_pinned: bool,
    pub best_channel: HarvestChannel,
    pub channels: Vec<HarvestChannel>,
    pub partition_local_rank: Option<usize>,
    pub judge_score: Option<f64>,
    pub matched_symbols: Vec<crate::MatchedSymbol>,
    pub file_capability: Option<priornoesis_graph::FileCapability>,
    pub community: Option<crate::CommunityMetadata>,
    pub docstring_evidence: Option<DocstringEvidenceRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShortlistDiagnostics {
    pub target_k_before_budget: usize,
    pub selected_indices_before_budget: Vec<usize>,
    pub shortlist_len: usize,
    pub estimated_context_bytes: usize,
    pub context_byte_budget: usize,
    pub tokenizer_model_independent_note: &'static str,
    pub requested_pinned_identities: usize,
    pub resolved_pinned_identities: usize,
    pub retained_pinned_identities: usize,
    pub missing_absent_or_shadowed: usize,
    pub missing_out_of_scope: usize,
    pub trivially_short_circuited: bool,
    pub reasons: Vec<ShortlistExpansionReason>,
    pub p1_expanded_short_names: Vec<String>,
    pub collision_group_truncated_by_max_shortlist: bool,
    pub tie_group_truncated: bool,
    pub budget_exhausted: bool,
    pub shortlist_truncated_by_budget: bool,
    pub optional_metadata_trimmed: bool,
    pub shortlist_partition_representation_omitted: bool,
    pub shortlist_partition_representation_lost_to_byte_budget: bool,
    pub shortlist_partition_representation_omitted_reason: Option<OmittedReason>,
    pub omitted_partitions: Vec<OmittedPartitionRecord>,
    pub synthetic_unverified: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ShortlistResult {
    pub view_generation_id: String,
    pub shortlist: Vec<ShortlistCandidate>,
    pub diagnostics: ShortlistDiagnostics,
    pub judgment: JudgmentDiagnostics,
    pub completeness: RetrievalCompleteness,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ShortlistError {
    #[error("invalid shortlist bounds min={min_shortlist}, max={max_shortlist}, hard_max={hard_max}")]
    InvalidShortlistBounds {
        min_shortlist: usize,
        max_shortlist: usize,
        hard_max: usize,
    },
    #[error("shortlist budget '{resource}' exceeded: actual {actual} > limit {limit}")]
    BudgetExceeded {
        resource: &'static str,
        actual: usize,
        limit: usize,
    },
    #[error("resolved pinned identities ({resolved}) exceed max_shortlist ({max_shortlist})")]
    PinnedIdentityCapacityExceeded { resolved: usize, max_shortlist: usize },
    #[error("mandatory bytes ({required_bytes}) of pinned identities exceed context_byte_budget ({context_byte_budget})")]
    PinnedContextBudgetExceeded {
        required_bytes: usize,
        context_byte_budget: usize,
    },
    #[error("stale or mismatched session during shortlist build: {reason}")]
    StaleOrMismatchedSession { reason: String },
}

pub fn candidate_mandatory_bytes(c: &RankedCandidate) -> usize {
    CANDIDATE_FIXED_OVERHEAD + c.rel_path.len() + c.view_generation_id.len()
}

fn default_synthetic_completeness(unverified: bool, final_count: usize) -> RetrievalCompleteness {
    let summary = if unverified {
        RetrievalSummaryStatus::UnverifiedExternal
    } else if final_count == 0 {
        RetrievalSummaryStatus::CompleteEmptyWithinObservedScope
    } else {
        RetrievalSummaryStatus::CompleteWithinObservedScope
    };
    let q = PartitionedSearchQuota::default();
    let empty_delta = PartitionCoverageRecord {
        partition: LexicalPartition::Delta,
        executed: false,
        floor_requested: q.min_delta_quota,
        floor_satisfied: 0,
        allocated_slots: 0,
        raw_eligible_returned: 0,
        exact_eligible_total: None,
        fetch_limit: 0,
        proven_truncated_at_fetch: false,
        hit_cap_possibly_saturated: false,
        raw_fetch_limit_zero: false,
        floor_limited_by_raw_fetch: false,
        scope_filter_applied_post_fetch: false,
        dropped_by_stage1_wide_limit: 0,
    };
    let empty_base = PartitionCoverageRecord {
        partition: LexicalPartition::Base,
        floor_requested: q.min_base_quota,
        ..empty_delta.clone()
    };
    let mut c = RetrievalCompleteness {
        summary,
        vocabulary_scope: if unverified {
            RetrievalVocabularyScope::UnverifiedExternalVocabulary
        } else {
            RetrievalVocabularyScope::IndexedPathSymbolAndBoundedStoredDocstrings
        },
        core_capability_unavailable: false,
        capability_unavailable: false,
        optional_metadata_unavailable: false,
        unsupported_capabilities: Vec::new(),
        unverified_external: unverified,
        upstream_saturated_or_truncated: false,
        hit_cap_possibly_saturated: false,
        proven_truncated: false,
        downstream_truncated: false,
        partial_parse_or_topology: false,
        partial_parse_observed_in_admitted_candidates: false,
        scope_filter_applied_post_fetch: false,
        partition_floor_reduced_by_pinned_precedence: false,
        exhaustive_repository_source_search: false,
        empty_is_not_proof_of_absence: false,
        empty_is_not_proof_of_source_absence: final_count == 0,
        empty_is_not_proof_of_indexed_absence: false,
        channel_coverage: Vec::new(),
        delta_partition: empty_delta,
        base_partition: empty_base,
        docstring_coverage: DocstringCoverageRecord {
            status: DocstringScanStatus::NotRequested,
            limit_hit: None,
            nodes_inspected: 0,
            non_empty_docstrings_inspected: 0,
            docstring_bytes_inspected: 0,
            per_node_truncations: 0,
            raw_matches_observed: 0,
            matching_files_observed: 0,
            truncated_file_candidates: 0,
        },
        documented_limitations: L3_DOCUMENTED_LIMITATIONS.to_vec(),
    };
    reconcile_completeness_for_final_count(&mut c, final_count, false);
    c
}

fn execute_shortlist_engine(
    judged: crate::judge::JudgedResultDto,
    completeness_opt: Option<RetrievalCompleteness>,
    policy: &ShortlistPolicy,
    comm_support: CapabilitySupport,
) -> Result<ShortlistResult, ShortlistError> {
    policy.validate()?;

    let ranked = judged.ranked;
    let judgment = judged.judgment;
    let scores = judged.judge_scores_by_rel_path;
    let n = ranked.candidates.len();
    let p_count = ranked
        .candidates
        .iter()
        .take_while(|c| c.identity_pinned)
        .count();
    let resolved_pinned = ranked.candidates.iter().filter(|c| c.identity_pinned).count();

    if resolved_pinned > policy.max_shortlist {
        return Err(ShortlistError::PinnedIdentityCapacityExceeded {
            resolved: resolved_pinned,
            max_shortlist: policy.max_shortlist,
        });
    }

    let mut pinned_required_bytes = 0usize;
    for c in ranked.candidates.iter().filter(|c| c.identity_pinned) {
        pinned_required_bytes = pinned_required_bytes.saturating_add(candidate_mandatory_bytes(c));
    }
    if pinned_required_bytes > policy.context_byte_budget {
        return Err(ShortlistError::PinnedContextBudgetExceeded {
            required_bytes: pinned_required_bytes,
            context_byte_budget: policy.context_byte_budget,
        });
    }

    let mut completeness = completeness_opt
        .unwrap_or_else(|| default_synthetic_completeness(ranked.synthetic_unverified, n));

    if n == 0 {
        reconcile_completeness_for_final_count(&mut completeness, 0, false);
        return Ok(ShortlistResult {
            view_generation_id: ranked.view_generation_id,
            shortlist: Vec::new(),
            diagnostics: ShortlistDiagnostics {
                target_k_before_budget: 0,
                selected_indices_before_budget: Vec::new(),
                shortlist_len: 0,
                estimated_context_bytes: 0,
                context_byte_budget: policy.context_byte_budget,
                tokenizer_model_independent_note: "context_byte_budget governs deterministic logical UTF-8 payload byte estimates only, not model BPE/SentencePiece tokens.",
                requested_pinned_identities: ranked.requested_pinned_identities,
                resolved_pinned_identities: resolved_pinned,
                retained_pinned_identities: 0,
                missing_absent_or_shadowed: ranked.missing_absent_or_shadowed,
                missing_out_of_scope: ranked.missing_out_of_scope,
                trivially_short_circuited: true,
                reasons: vec![ShortlistExpansionReason::EmptyCandidatePool],
                p1_expanded_short_names: Vec::new(),
                collision_group_truncated_by_max_shortlist: false,
                tie_group_truncated: false,
                budget_exhausted: false,
                shortlist_truncated_by_budget: false,
                optional_metadata_trimmed: false,
                shortlist_partition_representation_omitted: false,
                shortlist_partition_representation_lost_to_byte_budget: false,
                shortlist_partition_representation_omitted_reason: None,
                omitted_partitions: Vec::new(),
                synthetic_unverified: ranked.synthetic_unverified,
            },
            judgment,
            completeness,
        });
    }

    let mut reasons = Vec::new();
    let mut p1_expanded_short_names = Vec::new();
    let mut collision_group_truncated_by_max_shortlist = false;
    let mut tie_group_truncated = false;
    let mut trivially_short_circuited = false;
    let mut selected_indices: Vec<usize>;
    let mut omitted_partitions: Vec<OmittedPartitionRecord> = Vec::new();

    if ranked.trivial_exact_identity_eligible && p_count == n {
        trivially_short_circuited = true;
        reasons.push(ShortlistExpansionReason::TrivialExactIdentityShortCircuit);
        selected_indices = (0..n).collect();
    } else {
        let hard_cap = n.min(policy.max_shortlist);
        let mut target_k = n.min(policy.min_shortlist.max(p_count));

        // P1: AmbiguousShortNameCollision
        let mut primary_short_names: Vec<Option<String>> = vec![None; n];
        for (i, c) in ranked.candidates.iter().enumerate() {
            if c.tier == RankTier::ShortNameExact {
                let mut matched: BTreeSet<&str> = BTreeSet::new();
                for s in &c.matched_symbols {
                    if ranked.requested_short_names.is_empty()
                        || ranked.requested_short_names.contains(&s.name)
                    {
                        matched.insert(s.name.as_str());
                    }
                }
                primary_short_names[i] = matched.first().map(|s| (*s).to_string());
            }
        }
        let mut by_short_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (i, opt_sn) in primary_short_names.iter().enumerate() {
            if let Some(ref sn) = opt_sn {
                by_short_name.entry(sn.clone()).or_default().push(i);
            }
        }
        let mut p1_target = target_k;
        for (sn, indices) in by_short_name {
            let has_in = indices.iter().any(|&idx| idx < target_k);
            let has_out = indices.iter().any(|&idx| idx >= target_k);
            if has_in && has_out {
                let last_idx = *indices.last().expect("non-empty group");
                let needed_end = last_idx + 1;
                if needed_end > hard_cap {
                    collision_group_truncated_by_max_shortlist = true;
                }
                let bounded_end = needed_end.min(hard_cap);
                if bounded_end > target_k {
                    p1_expanded_short_names.push(sn);
                    p1_target = p1_target.max(bounded_end);
                } else if needed_end > hard_cap {
                    p1_expanded_short_names.push(sn);
                }
            }
        }
        if p1_target > target_k {
            target_k = p1_target;
            reasons.push(ShortlistExpansionReason::AmbiguousShortNameCollision);
        }

        // P2: LexicalTopRankTieGroup (strictly Tier 5 VerifiedLexicalOnly)
        if target_k > p_count
            && target_k < hard_cap
            && ranked.candidates[target_k - 1].tier == RankTier::VerifiedLexicalOnly
        {
            let b = &ranked.candidates[target_k - 1];
            let key = (
                b.tier,
                b.distinct_eligible_channel_count,
                b.partition_local_rank,
            );
            let mut tie_count = 0usize;
            for c in &ranked.candidates[target_k..] {
                if (c.tier, c.distinct_eligible_channel_count, c.partition_local_rank) == key {
                    tie_count += 1;
                } else {
                    break;
                }
            }
            if tie_count > 0 {
                let extra = tie_count
                    .min(MAX_TIE_GROUP_EXPANSION)
                    .min(hard_cap - target_k);
                if tie_count > extra {
                    tie_group_truncated = true;
                }
                if extra > 0 {
                    target_k += extra;
                    reasons.push(ShortlistExpansionReason::LexicalTopRankTieGroup);
                }
            }
        }

        selected_indices = (0..target_k).collect();

        // P3: MultiPartitionRepresentation (`ER-L3-03` & Section 3.1 exact 0/1/2-slot policy)
        let has_in_head = |ch: HarvestChannel| -> bool {
            selected_indices
                .iter()
                .any(|&idx| ranked.candidates[idx].channels.contains(&ch))
        };
        let first_in_tail = |ch: HarvestChannel| -> Option<usize> {
            (target_k..n).find(|&idx| ranked.candidates[idx].channels.contains(&ch))
        };

        let mut missing_list: Vec<(LexicalPartition, usize)> = Vec::new();
        if !has_in_head(HarvestChannel::LexicalSearchDelta) {
            if let Some(idx_d) = first_in_tail(HarvestChannel::LexicalSearchDelta) {
                missing_list.push((LexicalPartition::Delta, idx_d));
            }
        }
        if !has_in_head(HarvestChannel::LexicalSearchBase) {
            if let Some(idx_b) = first_in_tail(HarvestChannel::LexicalSearchBase) {
                missing_list.push((LexicalPartition::Base, idx_b));
            }
        }

        if !missing_list.is_empty() {
            let avail_slots = hard_cap.saturating_sub(target_k);
            let admit_count = missing_list.len().min(avail_slots);
            let mut admitted_tail: Vec<usize> = missing_list
                .iter()
                .take(admit_count)
                .map(|&(_, idx)| idx)
                .collect();
            admitted_tail.sort_unstable();
            admitted_tail.dedup();
            if !admitted_tail.is_empty() {
                selected_indices.extend(admitted_tail);
                reasons.push(ShortlistExpansionReason::MultiPartitionRepresentation);
            }
            for &(part, _) in missing_list.iter().skip(admit_count) {
                omitted_partitions.push(OmittedPartitionRecord {
                    partition: part,
                    reason: OmittedReason::MaxShortlistReached,
                });
            }
        }
    }

    let target_k_before_budget = selected_indices.len();
    let selected_indices_before_budget = selected_indices.clone();

    // Pass A (Mandatory Pinned) & Pass B (Strict Prefix Stop on Non-Pinned — ZERO Skip-Ahead!)
    let mut admitted_indices: Vec<usize> = Vec::with_capacity(selected_indices.len());
    let mut used_bytes = 0usize;
    for &idx in &selected_indices {
        if ranked.candidates[idx].identity_pinned {
            used_bytes += candidate_mandatory_bytes(&ranked.candidates[idx]);
            admitted_indices.push(idx);
        }
    }
    let mut budget_exhausted = false;
    let mut shortlist_truncated_by_budget = false;
    for &idx in &selected_indices {
        if ranked.candidates[idx].identity_pinned {
            continue;
        }
        let req_b = candidate_mandatory_bytes(&ranked.candidates[idx]);
        if used_bytes + req_b > policy.context_byte_budget {
            budget_exhausted = true;
            shortlist_truncated_by_budget = true;
            break;
        }
        used_bytes += req_b;
        admitted_indices.push(idx);
    }

    // Detect lexical partitions lost to byte budget between `selected_indices_before_budget` (or Stage 2) and `admitted_indices`
    let mut lost_to_byte_budget = false;
    for (ch, part) in [
        (HarvestChannel::LexicalSearchDelta, LexicalPartition::Delta),
        (HarvestChannel::LexicalSearchBase, LexicalPartition::Base),
    ] {
        let in_pre_budget = selected_indices_before_budget
            .iter()
            .any(|&idx| ranked.candidates[idx].channels.contains(&ch));
        let in_admitted = admitted_indices
            .iter()
            .any(|&idx| ranked.candidates[idx].channels.contains(&ch));
        if in_pre_budget && !in_admitted {
            lost_to_byte_budget = true;
            if !omitted_partitions.iter().any(|r| r.partition == part) {
                omitted_partitions.push(OmittedPartitionRecord {
                    partition: part,
                    reason: OmittedReason::ContextByteBudgetExhausted,
                });
            }
        }
    }

    let mut shortlist: Vec<ShortlistCandidate> = admitted_indices
        .iter()
        .map(|&idx| {
            let c = &ranked.candidates[idx];
            ShortlistCandidate {
                rel_path: c.rel_path.clone(),
                file_id: c.file_id,
                view_generation_id: c.view_generation_id.clone(),
                source: c.source,
                tier: c.tier,
                identity_pinned: c.identity_pinned,
                best_channel: c.best_channel,
                channels: c.channels.clone(),
                partition_local_rank: c.partition_local_rank,
                judge_score: scores.get(&c.rel_path).copied(),
                matched_symbols: Vec::new(),
                file_capability: None,
                community: None,
                docstring_evidence: None,
            }
        })
        .collect();

    // Pass C: Optional metadata attachment within remaining `context_byte_budget`
    let mut optional_metadata_trimmed = false;
    for (out_pos, &src_idx) in admitted_indices.iter().enumerate() {
        let src = &ranked.candidates[src_idx];
        let mut syms = src.matched_symbols.clone();
        syms.sort_by(|a, b| a.canonical_key.cmp(&b.canonical_key));
        if syms.len() > policy.max_symbols_per_shortlist_candidate {
            optional_metadata_trimmed = true;
            syms.truncate(policy.max_symbols_per_shortlist_candidate);
        }
        for sym in syms {
            let sb = 32 + sym.canonical_key.len() + sym.name.len() + sym.kind.len();
            if used_bytes + sb <= policy.context_byte_budget {
                used_bytes += sb;
                shortlist[out_pos].matched_symbols.push(sym);
            } else {
                optional_metadata_trimmed = true;
            }
        }
        if let Some(ref fc) = src.file_capability {
            let fb = 24
                + fc.language.len()
                + fc.parse_status.len()
                + fc.symbol_resolution.len()
                + fc.call_graph.len();
            if used_bytes + fb <= policy.context_byte_budget {
                used_bytes += fb;
                shortlist[out_pos].file_capability = Some(fc.clone());
            } else {
                optional_metadata_trimmed = true;
            }
        }
        if comm_support == CapabilitySupport::Supported {
            if let Some(ref cm) = src.community {
                let cb = 16 + cm.name.as_deref().map_or(0, str::len);
                if used_bytes + cb <= policy.context_byte_budget {
                    used_bytes += cb;
                    shortlist[out_pos].community = Some(cm.clone());
                } else {
                    optional_metadata_trimmed = true;
                }
            }
        }
        if let Some(ref dev) = src.docstring_evidence {
            let db = dev.shortlist_byte_charge();
            if used_bytes + db <= policy.context_byte_budget {
                used_bytes += db;
                shortlist[out_pos].docstring_evidence = Some(dev.clone());
            } else {
                optional_metadata_trimmed = true;
            }
        }
    }

    let retained_pinned = shortlist.iter().filter(|c| c.identity_pinned).count();
    let shortlist_omitted = !omitted_partitions.is_empty();
    let omitted_reason = if lost_to_byte_budget {
        Some(OmittedReason::ContextByteBudgetExhausted)
    } else {
        omitted_partitions.first().map(|r| r.reason)
    };
    let dropped_by_shortlist = shortlist.len() < n || shortlist_truncated_by_budget;
    reconcile_completeness_for_final_count(&mut completeness, shortlist.len(), dropped_by_shortlist);

    let shortlist_len = shortlist.len();
    Ok(ShortlistResult {
        view_generation_id: ranked.view_generation_id,
        shortlist,
        diagnostics: ShortlistDiagnostics {
            target_k_before_budget,
            selected_indices_before_budget,
            shortlist_len,
            estimated_context_bytes: used_bytes,
            context_byte_budget: policy.context_byte_budget,
            tokenizer_model_independent_note: "context_byte_budget governs deterministic logical UTF-8 payload byte estimates only, not model BPE/SentencePiece tokens.",
            requested_pinned_identities: ranked.requested_pinned_identities,
            resolved_pinned_identities: resolved_pinned,
            retained_pinned_identities: retained_pinned,
            missing_absent_or_shadowed: ranked.missing_absent_or_shadowed,
            missing_out_of_scope: ranked.missing_out_of_scope,
            trivially_short_circuited,
            reasons,
            p1_expanded_short_names,
            collision_group_truncated_by_max_shortlist,
            tie_group_truncated,
            budget_exhausted,
            shortlist_truncated_by_budget,
            optional_metadata_trimmed,
            shortlist_partition_representation_omitted: shortlist_omitted,
            shortlist_partition_representation_lost_to_byte_budget: lost_to_byte_budget,
            shortlist_partition_representation_omitted_reason: omitted_reason,
            omitted_partitions,
            synthetic_unverified: ranked.synthetic_unverified,
        },
        judgment,
        completeness,
    })
}

/// Verified Stage 3b finite adaptive shortlist builder (`ER-L3-01` & `ER-L3-03`).
pub fn build_shortlist_verified<'s>(
    session: &'s Stage0Session,
    judged: VerifiedJudged<'s>,
    policy: &ShortlistPolicy,
) -> Result<ShortlistResult, ShortlistError> {
    let verified = build_shortlist_verified_sealed(session, judged, policy)?;
    Ok(verified.dto)
}

/// Sealed session-bound Stage 3b shortlist carrier (`L4-RC07`).
///
/// Rejects mutating `shortlist` in place after L3 shortlist construction:
/// ```rust,compile_fail,E0596
/// fn check(verified: priornoesis_locate::VerifiedShortlist<'_>) {
///     verified.result().shortlist.clear();
/// }
/// ```
///
/// Rejects deserializing forged `VerifiedShortlist` values:
/// ```rust,compile_fail,E0277
/// fn check<T: serde::de::DeserializeOwned>(_v: T) {}
/// fn use_it() {
///     check::<priornoesis_locate::VerifiedShortlist<'static>>;
/// }
/// ```
pub struct VerifiedShortlist<'s> {
    pub(crate) session_ptr: Option<usize>,
    pub(crate) view_data_ptr: usize,
    pub(crate) handle: HarvestViewHandle<'s>,
    pub(crate) _seal: VerifiedSessionSeal,
    dto: ShortlistResult,
}

impl<'s> VerifiedShortlist<'s> {
    /// Immutable read-only borrow of the sealed Stage 3b shortlist DTO.
    pub fn result(&self) -> &ShortlistResult {
        &self.dto
    }

    /// Effective Stage 0 view generation bound to this shortlist.
    pub fn view_generation_id(&self) -> &str {
        self.handle.summary().effective_view_generation_id.as_str()
    }

    pub(crate) fn parts(
        &self,
    ) -> (
        Option<usize>,
        usize,
        &HarvestViewHandle<'s>,
        &ShortlistResult,
    ) {
        (
            self.session_ptr,
            self.view_data_ptr,
            &self.handle,
            &self.dto,
        )
    }
}

/// Verified Stage 3b finite adaptive shortlist builder returning a sealed `VerifiedShortlist<'s>`.
pub fn build_shortlist_verified_sealed<'s>(
    session: &'s Stage0Session,
    judged: VerifiedJudged<'s>,
    policy: &ShortlistPolicy,
) -> Result<VerifiedShortlist<'s>, ShortlistError> {
    let (session_ptr, view_data_ptr, handle, seal, dto, completeness) = judged.into_parts();
    if let Err(reason) = check_session_matches_verified(
        session,
        session_ptr,
        view_data_ptr,
        &handle,
        &dto.ranked.view_generation_id,
    ) {
        return Err(ShortlistError::StaleOrMismatchedSession { reason });
    }
    let comm_sup = handle.view().capabilities().communities;
    let shortlist_dto = execute_shortlist_engine(dto, Some(completeness), policy, comm_sup)?;
    Ok(VerifiedShortlist {
        session_ptr,
        view_data_ptr,
        handle,
        _seal: seal,
        dto: shortlist_dto,
    })
}

/// Deterministic logical UTF-8 payload byte charge for `ShortlistResult` (`L4-RC04`).
///
/// Covers all retained fields in `ShortlistResult` with fixed-width 8-byte charges for
/// index slices (`selected_indices_before_budget.len() * 8`, `admitted_positions.len() * 8`).
pub fn shortlist_result_logical_bytes(res: &ShortlistResult) -> usize {
    let mut total: usize = 128usize.saturating_add(res.view_generation_id.len());
    for c in &res.shortlist {
        let mut c_bytes: usize = 64usize
            .saturating_add(c.rel_path.len())
            .saturating_add(c.view_generation_id.len())
            .saturating_add(c.channels.len().saturating_mul(4));
        for sym in &c.matched_symbols {
            c_bytes = c_bytes
                .saturating_add(32)
                .saturating_add(sym.canonical_key.len())
                .saturating_add(sym.name.len())
                .saturating_add(sym.kind.len());
        }
        if let Some(ref fc) = c.file_capability {
            c_bytes = c_bytes
                .saturating_add(24)
                .saturating_add(fc.language.len())
                .saturating_add(fc.parse_status.len())
                .saturating_add(fc.symbol_resolution.len())
                .saturating_add(fc.call_graph.len());
        }
        if let Some(ref cm) = c.community {
            c_bytes = c_bytes
                .saturating_add(16)
                .saturating_add(cm.name.as_deref().map_or(0, str::len));
        }
        if let Some(ref dev) = c.docstring_evidence {
            c_bytes = c_bytes.saturating_add(dev.shortlist_byte_charge());
        }
        total = total.saturating_add(c_bytes);
    }

    let d = &res.diagnostics;
    let mut diag_bytes: usize = 96usize
        .saturating_add(d.reasons.len().saturating_mul(4))
        .saturating_add(d.omitted_partitions.len().saturating_mul(8))
        .saturating_add(d.tokenizer_model_independent_note.len())
        .saturating_add(d.selected_indices_before_budget.len().saturating_mul(8));
    for s in &d.p1_expanded_short_names {
        diag_bytes = diag_bytes.saturating_add(s.len());
    }
    total = total.saturating_add(diag_bytes);

    let j = &res.judgment;
    let mut judge_bytes: usize = 48usize.saturating_add(j.admitted_positions.len().saturating_mul(8));
    for q in &j.unknown_qids {
        judge_bytes = judge_bytes.saturating_add(q.len());
    }
    for q in &j.refused_qids {
        judge_bytes = judge_bytes.saturating_add(q.len());
    }
    total = total.saturating_add(judge_bytes);

    let rc = &res.completeness;
    let mut comp_bytes: usize = 160usize
        .saturating_add(rc.channel_coverage.len().saturating_mul(40))
        .saturating_add(64);
    for u in &rc.unsupported_capabilities {
        comp_bytes = comp_bytes.saturating_add(u.len());
    }
    for l in &rc.documented_limitations {
        comp_bytes = comp_bytes.saturating_add(l.len());
    }
    total.saturating_add(comp_bytes)
}

/// Explicitly isolated synthetic/unverified shortlist builder (`ER-L3-01`).
pub fn build_shortlist_unverified_synthetic(
    judged: UnverifiedSyntheticJudged,
    policy: &ShortlistPolicy,
    communities_support: CapabilitySupport,
) -> Result<ShortlistResult, ShortlistError> {
    execute_shortlist_engine(judged.dto, judged.completeness, policy, communities_support)
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LocatePolicy {
    pub harvest: HarvestL3Policy,
    pub rank: RankPolicy,
    pub judgment: JudgmentPolicy,
    pub shortlist: ShortlistPolicy,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LocateError {
    #[error(transparent)]
    Harvest(#[from] HarvestError),
    #[error(transparent)]
    Rank(#[from] RankError),
    #[error(transparent)]
    Judge(#[from] JudgeError),
    #[error(transparent)]
    Shortlist(#[from] ShortlistError),
}

/// End-to-end verified production pipeline (`Stage 0 -> Stage 1 -> Stage 2 -> Judge -> Shortlist`) (`ER-L3-01`).
pub fn locate_from_session(
    session: &Stage0Session,
    req: &HarvestRequest,
    policy: &LocatePolicy,
    backend: Option<&dyn DecisionBackend>,
) -> Result<ShortlistResult, LocateError> {
    let verified = locate_verified_from_session(session, req, policy, backend)?;
    Ok(verified.dto)
}

/// End-to-end verified production pipeline returning a session-sealed `VerifiedShortlist<'s>` (`L4-RC07`).
pub fn locate_verified_from_session<'s>(
    session: &'s Stage0Session,
    req: &HarvestRequest,
    policy: &LocatePolicy,
    backend: Option<&dyn DecisionBackend>,
) -> Result<VerifiedShortlist<'s>, LocateError> {
    let verified_harvest = harvest_verified_from_session(session, req, &policy.harvest)?;
    let verified_ranked = rank_verified(session, verified_harvest, &policy.rank)?;
    let verified_judged = judge_verified(session, verified_ranked, backend, &policy.judgment)?;
    Ok(build_shortlist_verified_sealed(
        session,
        verified_judged,
        &policy.shortlist,
    )?)
}

/// Explicitly isolated unverified/external end-to-end helper consuming `&HarvestViewHandle` (`L3-FIX-15`).
pub fn locate_unverified_external(
    handle: &HarvestViewHandle<'_>,
    req: &HarvestRequest,
    policy: &LocatePolicy,
    backend: Option<&dyn DecisionBackend>,
) -> Result<ShortlistResult, LocateError> {
    let input = crate::harvest::evaluate_unverified_external_harvest(handle, req, &policy.harvest)?;
    let ranked = crate::rank::rank_unverified_synthetic(&input, &policy.rank)?;
    let judged = crate::judge::judge_unverified_synthetic(ranked, backend, &policy.judgment)?;
    let comm_sup = handle.view().capabilities().communities;
    Ok(build_shortlist_unverified_synthetic(
        judged,
        &policy.shortlist,
        comm_sup,
    )?)
}

