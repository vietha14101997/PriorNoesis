use crate::freshness::{HarvestProvenanceAuthority, HarvestViewHandle, Stage0Session};
use crate::harvest::{
    c2_tier_helper, CandidateSource, CommunityMetadata, DocstringEvidenceRecord, HarvestChannel,
    LexicalScoreRecord, MatchedSymbol, PartitionedHarvestRecord, RetrievalCompleteness,
    VerifiedHarvest, VerifiedSessionSeal,
};
use priornoesis_graph::{FileCapability, FileId, FileUnresolvedItems, GraphIndexView};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeSet;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum RankTier {
    CanonicalKey = 0,
    ExactFilePath = 1,
    ShortNameExact = 2,
    ShortNamePrefix = 3,
    PathPrefix = 4,
    VerifiedLexicalOnly = 5,
    VerifiedStoredDocstringOnly = 6,
    UnverifiedExternalLexicalOnly = 7,
}

impl RankTier {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn is_pinned(self) -> bool {
        matches!(self, Self::CanonicalKey | Self::ExactFilePath)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RankPolicy {
    pub require_partition_local_rank_for_verified_lexical: bool,
}

impl RankPolicy {
    pub fn verified_default() -> Self {
        Self {
            require_partition_local_rank_for_verified_lexical: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RankedCandidate {
    pub rel_path: String,
    pub file_id: Option<FileId>,
    pub view_generation_id: String,
    pub source: CandidateSource,
    pub tier: RankTier,
    pub identity_pinned: bool,
    pub best_channel: HarvestChannel,
    pub channels: Vec<HarvestChannel>,
    pub distinct_eligible_channel_count: usize,
    pub partition_local_rank: Option<usize>,
    pub lexical_score: Option<LexicalScoreRecord>,
    pub docstring_evidence: Option<DocstringEvidenceRecord>,
    pub matched_symbols: Vec<MatchedSymbol>,
    pub file_capability: Option<FileCapability>,
    pub unresolved_items: FileUnresolvedItems,
    pub community: Option<CommunityMetadata>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RankedResultDto {
    pub view_generation_id: String,
    pub normalized_query: String,
    pub requested_short_names: Vec<String>,
    pub requested_pinned_identities: usize,
    pub resolved_pinned_identities: usize,
    pub missing_absent_or_shadowed: usize,
    pub missing_out_of_scope: usize,
    pub trivial_exact_identity_eligible: bool,
    pub partition_floor_reduced_by_pinned_precedence: bool,
    pub provenance_authority: HarvestProvenanceAuthority,
    pub freshness_state_kind: Option<crate::freshness::FreshnessStateKind>,
    pub synthetic_unverified: bool,
    pub candidates: Vec<RankedCandidate>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RankError {
    #[error("stale or mismatched session/handle during ranking: {reason}")]
    StaleOrMismatchedSession { reason: String },
    #[error("candidate '{rel_path}' has empty channel evidence")]
    EmptyChannelEvidence { rel_path: String },
    #[error("candidate '{rel_path}' has duplicate or inconsistent channel evidence")]
    DuplicateOrInconsistentChannels { rel_path: String },
    #[error("candidate '{rel_path}' mixes Delta and Base partition evidence")]
    ConflictingPartitionEvidence { rel_path: String },
    #[error("candidate '{rel_path}' has invalid lexical score (bits=0x{bits:08x})")]
    InvalidLexicalScore { rel_path: String, bits: u32 },
    #[error("candidate '{rel_path}' carries lexical channel without valid partition_local_rank")]
    MissingPartitionLocalRank { rel_path: String },
    #[error("candidate '{rel_path}' carries unverified external score on a verified session")]
    UnverifiedScoreOnVerifiedSession { rel_path: String },
    #[error("candidate '{rel_path}' has missing or invalid docstring evidence")]
    MissingOrInvalidDocstringEvidence { rel_path: String },
    #[error("docstring-only candidate '{rel_path}' illegally carries a fabricated lexical score or rank")]
    FabricatedLexicalScoreOnDocstringOnly { rel_path: String },
}

pub struct VerifiedRanked<'s> {
    pub(crate) session_ptr: Option<usize>,
    pub(crate) view_data_ptr: usize,
    pub(crate) handle: HarvestViewHandle<'s>,
    pub(crate) _seal: VerifiedSessionSeal,
    pub(crate) dto: RankedResultDto,
    pub(crate) completeness: RetrievalCompleteness,
}

impl<'s> VerifiedRanked<'s> {
    pub fn result(&self) -> &RankedResultDto {
        &self.dto
    }

    pub fn completeness(&self) -> &RetrievalCompleteness {
        &self.completeness
    }

    pub fn docstring_evidence_for(&self, rel_path: &str) -> Option<&DocstringEvidenceRecord> {
        self.dto
            .candidates
            .iter()
            .find(|c| c.rel_path == rel_path)
            .and_then(|c| c.docstring_evidence.as_ref())
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        Option<usize>,
        usize,
        HarvestViewHandle<'s>,
        VerifiedSessionSeal,
        RankedResultDto,
        RetrievalCompleteness,
    ) {
        (
            self.session_ptr,
            self.view_data_ptr,
            self.handle,
            self._seal,
            self.dto,
            self.completeness,
        )
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct UnverifiedSyntheticRankCandidate {
    pub rel_path: String,
    pub file_id: Option<FileId>,
    pub view_generation_id: String,
    pub source: CandidateSource,
    pub best_channel: Option<HarvestChannel>,
    pub channels: Vec<HarvestChannel>,
    pub matched_symbols: Vec<MatchedSymbol>,
    pub lexical_score: Option<LexicalScoreRecord>,
    pub partition_local_rank: Option<usize>,
    pub docstring_evidence: Option<DocstringEvidenceRecord>,
    pub file_capability: Option<FileCapability>,
    pub unresolved_items: FileUnresolvedItems,
    pub community: Option<CommunityMetadata>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct UnverifiedSyntheticRankInput {
    pub view_generation_id: String,
    pub normalized_query: String,
    pub requested_short_names: Vec<String>,
    pub requested_pinned_identities: usize,
    pub missing_absent_or_shadowed: usize,
    pub missing_out_of_scope: usize,
    pub trivial_exact_identity_eligible: bool,
    pub candidates: Vec<UnverifiedSyntheticRankCandidate>,
    pub completeness: Option<RetrievalCompleteness>,
    pub simulated_provenance_authority: Option<HarvestProvenanceAuthority>,
}

#[derive(Debug, Clone)]
pub struct UnverifiedSyntheticRanked {
    pub dto: RankedResultDto,
    pub completeness: Option<RetrievalCompleteness>,
}

impl UnverifiedSyntheticRanked {
    pub fn result(&self) -> &RankedResultDto {
        &self.dto
    }
}

struct CandidateValidationInput {
    rel_path: String,
    file_id: Option<FileId>,
    view_gen: String,
    source: CandidateSource,
    explicit_best: Option<HarvestChannel>,
    channels: Vec<HarvestChannel>,
    matched_symbols: Vec<MatchedSymbol>,
    lexical_score: Option<LexicalScoreRecord>,
    partition_local_rank: Option<usize>,
    docstring_evidence: Option<DocstringEvidenceRecord>,
    file_capability: Option<FileCapability>,
    unresolved_items: FileUnresolvedItems,
    community: Option<CommunityMetadata>,
    authority: HarvestProvenanceAuthority,
    require_local_rank: bool,
}

fn validate_and_build_ranked_candidate(
    input: CandidateValidationInput,
) -> Result<RankedCandidate, RankError> {
    let CandidateValidationInput {
        rel_path,
        file_id,
        view_gen,
        source,
        explicit_best,
        channels,
        matched_symbols,
        lexical_score,
        partition_local_rank,
        docstring_evidence,
        file_capability,
        unresolved_items,
        community,
        authority,
        require_local_rank,
    } = input;
    if channels.is_empty() {
        return Err(RankError::EmptyChannelEvidence { rel_path });
    }
    let mut seen = BTreeSet::new();
    for &ch in &channels {
        if !seen.insert(ch) {
            return Err(RankError::DuplicateOrInconsistentChannels { rel_path });
        }
    }
    let min_ch = *seen.first().expect("non-empty channel set");
    if let Some(best) = explicit_best {
        if best != min_ch {
            return Err(RankError::DuplicateOrInconsistentChannels { rel_path });
        }
    }
    let mut canonical_channels: Vec<HarvestChannel> = seen.iter().copied().collect();
    canonical_channels.sort();

    let has_delta = seen.contains(&HarvestChannel::LexicalSearchDelta)
        || seen.contains(&HarvestChannel::StoredDocstringDelta);
    let has_base = seen.contains(&HarvestChannel::LexicalSearchBase)
        || seen.contains(&HarvestChannel::StoredDocstringBase);
    if has_delta && has_base {
        return Err(RankError::ConflictingPartitionEvidence { rel_path });
    }

    if let Some(ref ls) = lexical_score {
        if !ls.score.is_finite() || ls.score < 0.0 {
            return Err(RankError::InvalidLexicalScore {
                rel_path,
                bits: ls.score.to_bits(),
            });
        }
    }

    let is_verified_session = authority == HarvestProvenanceAuthority::VerifiedStage0Session;
    if is_verified_session
        && (seen.contains(&HarvestChannel::LexicalSearchUnverifiedExternal)
            || matches!(
                lexical_score.as_ref().map(|l| l.comparability),
                Some(crate::ScoreComparability::UnverifiedExternalScore)
            ))
    {
        return Err(RankError::UnverifiedScoreOnVerifiedSession { rel_path });
    }

    let has_verified_lex = seen.contains(&HarvestChannel::LexicalSearchDelta)
        || seen.contains(&HarvestChannel::LexicalSearchBase);
    if has_verified_lex && require_local_rank {
        match partition_local_rank {
            Some(r) if r >= 1 => {}
            _ => return Err(RankError::MissingPartitionLocalRank { rel_path }),
        }
    }

    let has_doc_delta = seen.contains(&HarvestChannel::StoredDocstringDelta);
    let has_doc_base = seen.contains(&HarvestChannel::StoredDocstringBase);
    if has_doc_delta || has_doc_base {
        let Some(ref dev) = docstring_evidence else {
            return Err(RankError::MissingOrInvalidDocstringEvidence { rel_path });
        };
        if dev.matched_term_count == 0
            || dev.matched_node_count == 0
            || dev.matched_terms.is_empty()
            || (has_doc_delta && dev.partition != priornoesis_graph::DocstringPartition::Delta)
            || (has_doc_base && dev.partition != priornoesis_graph::DocstringPartition::Base)
        {
            return Err(RankError::MissingOrInvalidDocstringEvidence { rel_path });
        }
    } else if docstring_evidence.is_some() {
        return Err(RankError::MissingOrInvalidDocstringEvidence { rel_path });
    }

    let tier = c2_tier_helper(min_ch);
    if tier == RankTier::VerifiedStoredDocstringOnly
        && (lexical_score.is_some() || partition_local_rank.is_some())
    {
        return Err(RankError::FabricatedLexicalScoreOnDocstringOnly { rel_path });
    }

    let distinct_eligible_channel_count = seen
        .iter()
        .filter(|&&c| c != HarvestChannel::LexicalSearchUnverifiedExternal)
        .count();

    Ok(RankedCandidate {
        rel_path,
        file_id,
        view_generation_id: view_gen,
        source,
        tier,
        identity_pinned: tier.is_pinned(),
        best_channel: min_ch,
        channels: canonical_channels,
        distinct_eligible_channel_count,
        partition_local_rank,
        lexical_score,
        docstring_evidence,
        matched_symbols,
        file_capability,
        unresolved_items,
        community,
    })
}

pub(crate) fn compare_ranked_candidates(a: &RankedCandidate, b: &RankedCandidate) -> Ordering {
    a.tier
        .cmp(&b.tier)
        .then_with(|| {
            b.distinct_eligible_channel_count
                .cmp(&a.distinct_eligible_channel_count)
        })
        .then_with(|| {
            if a.tier == RankTier::VerifiedStoredDocstringOnly {
                let da = a.docstring_evidence.as_ref();
                let db = b.docstring_evidence.as_ref();
                db.map_or(0, |d| d.matched_term_count)
                    .cmp(&da.map_or(0, |d| d.matched_term_count))
                    .then_with(|| {
                        db.map_or(0, |d| d.matched_node_count)
                            .cmp(&da.map_or(0, |d| d.matched_node_count))
                    })
            } else {
                a.partition_local_rank
                    .unwrap_or(usize::MAX)
                    .cmp(&b.partition_local_rank.unwrap_or(usize::MAX))
            }
        })
        .then_with(|| a.rel_path.cmp(&b.rel_path))
}

pub(crate) fn check_session_matches_verified(
    session: &Stage0Session,
    session_ptr: Option<usize>,
    view_data_ptr: usize,
    handle: &HarvestViewHandle<'_>,
    dto_view_gen: &str,
) -> Result<(), String> {
    if let Some(sp) = session_ptr {
        if sp != (session as *const Stage0Session as usize) {
            return Err("Stage0Session pointer mismatch".to_string());
        }
    }
    let Some(active) = session.active_view() else {
        return Err("Stage0Session is not usable (no active_view)".to_string());
    };
    let active_ptr = (active as *const dyn GraphIndexView as *const ()) as usize;
    if active_ptr != view_data_ptr {
        return Err("Stage0Session active_view identity mismatch".to_string());
    }
    if session.provenance_summary() != Some(handle.summary()) {
        return Err("Stage0Session provenance_summary mismatch".to_string());
    }
    if dto_view_gen != handle.summary().effective_view_generation_id {
        return Err("effective_view_generation_id drift".to_string());
    }
    Ok(())
}

/// Verified Stage 2 C2 deterministic ranking consuming opaque `VerifiedHarvest` (`ER-L3-01` & `RC-L3-02`).
pub fn rank_verified<'s>(
    session: &'s Stage0Session,
    harvest: VerifiedHarvest<'s>,
    policy: &RankPolicy,
) -> Result<VerifiedRanked<'s>, RankError> {
    let (session_ptr, view_data_ptr, handle, seal, record, raw_dto, completeness) =
        harvest.into_parts();
    if let Err(reason) = check_session_matches_verified(
        session,
        session_ptr,
        view_data_ptr,
        &handle,
        &raw_dto.view_generation_id,
    ) {
        return Err(RankError::StaleOrMismatchedSession { reason });
    }

    let PartitionedHarvestRecord {
        mut partition_local_ranks,
        mut docstring_evidence,
        requested_short_names,
        normalized_query,
        requested_pinned_identities,
        missing_absent_or_shadowed,
        missing_out_of_scope,
        trivial_exact_identity_eligible,
        partition_floor_reduced_by_pinned_precedence,
    } = record;

    let authority = handle.summary().authority;
    let require_lr = policy.require_partition_local_rank_for_verified_lexical
        || authority == HarvestProvenanceAuthority::VerifiedStage0Session;

    let mut ranked = Vec::with_capacity(raw_dto.candidates.len());
    for c in raw_dto.candidates {
        let local_rank = partition_local_ranks.remove(&c.rel_path);
        let doc_ev = docstring_evidence.remove(&c.rel_path);
        ranked.push(validate_and_build_ranked_candidate(
            CandidateValidationInput {
                rel_path: c.rel_path,
                file_id: c.file_id,
                view_gen: c.view_generation_id,
                source: c.source,
                explicit_best: Some(c.best_channel),
                channels: c.channels,
                matched_symbols: c.matched_symbols,
                lexical_score: c.lexical_score,
                partition_local_rank: local_rank,
                docstring_evidence: doc_ev,
                file_capability: c.file_capability,
                unresolved_items: c.unresolved_items,
                community: c.community,
                authority,
                require_local_rank: require_lr,
            },
        )?);
    }

    ranked.sort_by(compare_ranked_candidates);
    let resolved_pinned_identities = ranked.iter().filter(|c| c.identity_pinned).count();

    Ok(VerifiedRanked {
        session_ptr,
        view_data_ptr,
        handle,
        _seal: seal,
        dto: RankedResultDto {
            view_generation_id: raw_dto.view_generation_id,
            normalized_query,
            requested_short_names,
            requested_pinned_identities,
            resolved_pinned_identities,
            missing_absent_or_shadowed,
            missing_out_of_scope,
            trivial_exact_identity_eligible,
            partition_floor_reduced_by_pinned_precedence,
            provenance_authority: raw_dto.diagnostics.provenance_authority,
            freshness_state_kind: raw_dto.diagnostics.freshness_state_kind,
            synthetic_unverified: false,
            candidates: ranked,
        },
        completeness,
    })
}

/// Strictly isolated synthetic/external Stage-2 ranking entrypoint (`ER-L3-01`).
/// Produces `UnverifiedSyntheticRanked` (zero `From`/`Into` to `VerifiedRanked`) stamped `synthetic_unverified = true`.
pub fn rank_unverified_synthetic(
    input: &UnverifiedSyntheticRankInput,
    policy: &RankPolicy,
) -> Result<UnverifiedSyntheticRanked, RankError> {
    let validation_auth = input
        .simulated_provenance_authority
        .unwrap_or(HarvestProvenanceAuthority::UnverifiedExternalView);
    let mut ranked = Vec::with_capacity(input.candidates.len());
    for c in &input.candidates {
        ranked.push(validate_and_build_ranked_candidate(
            CandidateValidationInput {
                rel_path: c.rel_path.clone(),
                file_id: c.file_id,
                view_gen: if c.view_generation_id.is_empty() {
                    input.view_generation_id.clone()
                } else {
                    c.view_generation_id.clone()
                },
                source: c.source,
                explicit_best: c.best_channel,
                channels: c.channels.clone(),
                matched_symbols: c.matched_symbols.clone(),
                lexical_score: c.lexical_score.clone(),
                partition_local_rank: c.partition_local_rank,
                docstring_evidence: c.docstring_evidence.clone(),
                file_capability: c.file_capability.clone(),
                unresolved_items: c.unresolved_items.clone(),
                community: c.community.clone(),
                authority: validation_auth,
                require_local_rank: policy.require_partition_local_rank_for_verified_lexical,
            },
        )?);
    }

    ranked.sort_by(compare_ranked_candidates);
    let resolved_pinned_identities = ranked.iter().filter(|c| c.identity_pinned).count();

    Ok(UnverifiedSyntheticRanked {
        dto: RankedResultDto {
            view_generation_id: input.view_generation_id.clone(),
            normalized_query: input.normalized_query.clone(),
            requested_short_names: input.requested_short_names.clone(),
            requested_pinned_identities: input.requested_pinned_identities,
            resolved_pinned_identities,
            missing_absent_or_shadowed: input.missing_absent_or_shadowed,
            missing_out_of_scope: input.missing_out_of_scope,
            trivial_exact_identity_eligible: input.trivial_exact_identity_eligible,
            partition_floor_reduced_by_pinned_precedence: false,
            provenance_authority: HarvestProvenanceAuthority::UnverifiedExternalView,
            freshness_state_kind: None,
            synthetic_unverified: true,
            candidates: ranked,
        },
        completeness: input.completeness.clone(),
    })
}
