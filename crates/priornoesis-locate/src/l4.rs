use crate::freshness::{SourceApplicabilitySnapshot, Stage0ActiveView, Stage0Session};
use crate::impact::{
    compute_impact_1hop, enforce_impact_cap, historical_report_logical_bytes,
    impact_diagnostics_logical_bytes, impact_relation_logical_bytes, impact_result_logical_bytes,
    impact_seed_logical_bytes, HistoricalBaseContext, HistoricalBaseSeedRef, ImpactError,
    ImpactPolicy, L4ImpactResult,
};
use crate::memory_bridge::{
    enforce_memory_cap, evaluate_memory_context, memory_context_logical_bytes,
    memory_diagnostics_logical_bytes, validated_memory_advisory_logical_bytes, L4MemoryContext,
    MemoryBridgeError, MemoryPolicy, MemorySessionView, SessionVerificationAuthority,
};
use crate::rank::check_session_matches_verified;
use crate::shortlist::{shortlist_result_logical_bytes, ShortlistResult, VerifiedShortlist};
use priornoesis_graph::{AggregateImpactBudgetState, GraphIndexView};
use priornoesis_symbol::AnchorResolver;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const L4_ENVELOPE_FIXED_BYTES: usize = 128;
pub const LOCATE_RESULT_SCHEMA_VERSION: u32 = 2;
pub const LOCATE_RESULT_TTL_SECS: f64 = 86_400.0;
pub const MIN_TOTAL_L4_DTO_BYTES: usize = 1_024;
pub const DEFAULT_TOTAL_L4_DTO_BYTES: usize = 262_144;
pub const HARD_MAX_TOTAL_L4_DTO_BYTES: usize = 1_048_576;

pub const L4_DOCUMENTED_LIMITATIONS: &[&str] = &[
    "Recursive graph impact traversal is strictly capped at 1 hop.",
    "L4 read-only memory retrieval authorizes SQLite rollback mode hdr[18..20] == [1, 1] only; live WAL mode is deferred to L5.",
    "L4 read-only retrieval does not claim production Memory availability completion or regime B activation.",
    "Anchor AST-v2 128-bit verification verifies code-anchor identity only and never evaluates free-text claim truth.",
    "Logical UTF-8 byte accounting bounds retained DTO and intermediate payloads, not OS heap/RSS or SQLite internal page work.",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct L4Request {
    pub store_key: String,
    pub memory_db_path: Option<PathBuf>,
    pub explicit_seed_canonical_keys: Vec<String>,
    pub historical_base_seeds: Vec<HistoricalBaseSeedRef>,
    pub memory_candidate_files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L4Policy {
    pub impact: ImpactPolicy,
    pub memory: MemoryPolicy,
    pub max_total_l4_dto_bytes: usize,
    pub now_unix_secs: Option<u64>,
}

impl Default for L4Policy {
    fn default() -> Self {
        Self {
            impact: ImpactPolicy::default(),
            memory: MemoryPolicy::default(),
            max_total_l4_dto_bytes: DEFAULT_TOTAL_L4_DTO_BYTES,
            now_unix_secs: None,
        }
    }
}

impl L4Policy {
    pub fn l5_production_wal() -> Self {
        Self {
            impact: ImpactPolicy::default(),
            memory: MemoryPolicy::l5_production_wal(),
            max_total_l4_dto_bytes: DEFAULT_TOTAL_L4_DTO_BYTES,
            now_unix_secs: None,
        }
    }
    pub fn validate(&self) -> Result<(), L4Error> {
        if self.max_total_l4_dto_bytes < MIN_TOTAL_L4_DTO_BYTES
            || self.max_total_l4_dto_bytes > HARD_MAX_TOTAL_L4_DTO_BYTES
        {
            return Err(L4Error::InvalidTotalBudget {
                actual: self.max_total_l4_dto_bytes,
                min: MIN_TOTAL_L4_DTO_BYTES,
                hard_max: HARD_MAX_TOTAL_L4_DTO_BYTES,
            });
        }
        self.impact.validate()?;
        self.memory.validate()?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L4ResourceAccounting {
    pub l4_envelope_fixed_bytes: usize,
    pub shortlist_logical_bytes: usize,
    pub impact_logical_bytes: usize,
    pub memory_logical_bytes: usize,
    pub total_l4_dto_bytes: usize,
    pub max_total_l4_dto_bytes: usize,
    pub shortlist_preserved_unmodified: bool,
    pub pre_clone_shortlist_gate_passed: bool,
    pub total_budget_trimmed_optional_l4: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct L4Result {
    pub shortlist: ShortlistResult,
    pub impact: L4ImpactResult,
    pub memory: L4MemoryContext,
    pub accounting: L4ResourceAccounting,
    pub provenance_verified: bool,
    pub l4_limitations: Vec<&'static str>,
}

#[derive(Debug, Error)]
pub enum L4Error {
    #[error("stale or mismatched Stage0Session for VerifiedShortlist: {reason}")]
    StaleOrMismatchedSession { reason: String },
    #[error(
        "mandatory shortlist logical bytes ({shortlist_bytes} + {envelope_bytes} envelope) exceed max_total_l4_dto_bytes ({max_total_l4_dto_bytes}); shortlist cannot be truncated or reordered"
    )]
    MandatoryShortlistExceedsTotalBudget {
        shortlist_bytes: usize,
        envelope_bytes: usize,
        max_total_l4_dto_bytes: usize,
    },
    #[error(
        "max_total_l4_dto_bytes ({actual}) outside allowed domain [{min}, {hard_max}]"
    )]
    InvalidTotalBudget {
        actual: usize,
        min: usize,
        hard_max: usize,
    },
    #[error("invalid impact policy or budget error: {0}")]
    Impact(#[from] ImpactError),
    #[error("invalid memory policy or budget error: {0}")]
    Memory(#[from] MemoryBridgeError),
}

pub fn compute_l4_result_logical_bytes(
    shortlist: &ShortlistResult,
    impact: &L4ImpactResult,
    memory: &L4MemoryContext,
) -> (usize, usize, usize, usize) {
    let s_bytes = shortlist_result_logical_bytes(shortlist);
    let i_bytes = impact_result_logical_bytes(impact);
    let m_bytes = memory_context_logical_bytes(memory);
    let total = L4_ENVELOPE_FIXED_BYTES
        .saturating_add(s_bytes)
        .saturating_add(i_bytes)
        .saturating_add(m_bytes);
    (total, s_bytes, i_bytes, m_bytes)
}

pub fn check_pre_clone_shortlist_budget(
    shortlist: &ShortlistResult,
    max_total_l4_dto_bytes: usize,
) -> Result<usize, L4Error> {
    let shortlist_bytes = shortlist_result_logical_bytes(shortlist);
    let required = L4_ENVELOPE_FIXED_BYTES.saturating_add(shortlist_bytes);
    if required > max_total_l4_dto_bytes {
        return Err(L4Error::MandatoryShortlistExceedsTotalBudget {
            shortlist_bytes,
            envelope_bytes: L4_ENVELOPE_FIXED_BYTES,
            max_total_l4_dto_bytes,
        });
    }
    Ok(shortlist_bytes)
}

/// Verified L4 read-only impact & session-coherent memory analyzer (`L4-RC07`).
///
/// Rejects passing an unsealed `&ShortlistResult` instead of `&VerifiedShortlist<'s>`:
/// ```rust,compile_fail,E0308
/// fn check(
///     session: &priornoesis_locate::Stage0Session,
///     unsealed: &priornoesis_locate::ShortlistResult,
///     req: &priornoesis_locate::L4Request,
///     policy: &priornoesis_locate::L4Policy,
/// ) {
///     let _ = priornoesis_locate::analyze_l4_verified(session, unsealed, req, policy);
/// }
/// ```
pub fn analyze_l4_verified<'s>(
    session: &'s Stage0Session,
    verified: &VerifiedShortlist<'s>,
    req: &L4Request,
    policy: &L4Policy,
) -> Result<L4Result, L4Error> {
    policy.validate()?;

    let (session_ptr, view_data_ptr, handle, shortlist_ref) = verified.parts();
    if let Err(reason) = check_session_matches_verified(
        session,
        session_ptr,
        view_data_ptr,
        handle,
        &shortlist_ref.view_generation_id,
    ) {
        return Err(L4Error::StaleOrMismatchedSession { reason });
    }

    // L4-RC04: Enforce mandatory shortlist logical byte gate BEFORE cloning ShortlistResult.
    let shortlist_bytes =
        check_pre_clone_shortlist_budget(shortlist_ref, policy.max_total_l4_dto_bytes)?;

    let seed_files: Vec<String> = shortlist_ref
        .shortlist
        .iter()
        .map(|c| c.rel_path.clone())
        .collect();
    let candidate_files: Vec<String> = if req.memory_candidate_files.is_empty() {
        seed_files.clone()
    } else {
        req.memory_candidate_files.clone()
    };

    let (historical_ctx, is_dirty_overlay) = match session.active_view_enum() {
        Some(Stage0ActiveView::OverlayMmap(ov)) => (
            HistoricalBaseContext::OverlayMmap(ov),
            ov.is_dirty_overlay(),
        ),
        Some(Stage0ActiveView::OverlayOwned(ov)) => (
            HistoricalBaseContext::OverlayOwned(ov),
            ov.is_dirty_overlay(),
        ),
        _ => (HistoricalBaseContext::None, false),
    };

    let mut impact = compute_impact_1hop(
        handle.view(),
        &seed_files,
        &req.explicit_seed_canonical_keys,
        &req.historical_base_seeds,
        historical_ctx,
        &policy.impact,
        false,
        is_dirty_overlay,
        None,
    )?;

    let lookup_digest = |rel: &str| session.captured_file_blake3(rel);
    let lookup_dirty = |rel: &str| session.captured_dirty_overlay_source(rel);
    let mem_ctx_view = MemorySessionView {
        session_authority: SessionVerificationAuthority::VerifiedStage0Session,
        worktree_root: session.worktree_root(),
        view: handle.view(),
        captured_digests: None,
        lookup_captured_digest: Some(&lookup_digest),
        lookup_dirty_source: Some(&lookup_dirty),
        external_resolver: None,
        now_unix_secs: policy.now_unix_secs.map(|v| v as f64),
    };
    let mut memory = evaluate_memory_context(
        req.memory_db_path.as_deref(),
        &req.store_key,
        &candidate_files,
        &mem_ctx_view,
        &policy.memory,
    )?;

    let (total_trimmed, i_bytes, m_bytes) = enforce_combined_l4_budget(
        shortlist_bytes,
        &mut impact,
        &mut memory,
        policy.max_total_l4_dto_bytes,
    )?;

    let shortlist_clone = shortlist_ref.clone();
    let total_bytes = L4_ENVELOPE_FIXED_BYTES
        .saturating_add(shortlist_bytes)
        .saturating_add(i_bytes)
        .saturating_add(m_bytes);

    Ok(L4Result {
        shortlist: shortlist_clone,
        impact,
        memory,
        accounting: L4ResourceAccounting {
            l4_envelope_fixed_bytes: L4_ENVELOPE_FIXED_BYTES,
            shortlist_logical_bytes: shortlist_bytes,
            impact_logical_bytes: i_bytes,
            memory_logical_bytes: m_bytes,
            total_l4_dto_bytes: total_bytes,
            max_total_l4_dto_bytes: policy.max_total_l4_dto_bytes,
            shortlist_preserved_unmodified: true,
            pre_clone_shortlist_gate_passed: true,
            total_budget_trimmed_optional_l4: total_trimmed,
        },
        provenance_verified: true,
        l4_limitations: L4_DOCUMENTED_LIMITATIONS.to_vec(),
    })
}

/// Strictly isolated synthetic/external L4 entrypoint (`provenance_verified = false`, never grants verified Stage 0 session authority).
#[allow(clippy::too_many_arguments)]
pub fn analyze_l4_unverified_external(
    shortlist: &ShortlistResult,
    view: &dyn GraphIndexView,
    historical_base: Option<(&dyn GraphIndexView, &str)>,
    external_resolver: Option<&dyn AnchorResolver>,
    worktree_root: Option<&Path>,
    captured_digests: Option<&BTreeMap<String, ([u8; 32], usize)>>,
    is_dirty_overlay: bool,
    req: &L4Request,
    policy: &L4Policy,
    aggregate_override: Option<&mut AggregateImpactBudgetState>,
) -> Result<L4Result, L4Error> {
    policy.validate()?;

    let shortlist_bytes =
        check_pre_clone_shortlist_budget(shortlist, policy.max_total_l4_dto_bytes)?;

    let seed_files: Vec<String> = shortlist
        .shortlist
        .iter()
        .map(|c| c.rel_path.clone())
        .collect();
    let candidate_files: Vec<String> = if req.memory_candidate_files.is_empty() {
        seed_files.clone()
    } else {
        req.memory_candidate_files.clone()
    };

    let hist_ctx = match historical_base {
        Some((bv, payload_hex)) => HistoricalBaseContext::External {
            base_view: bv,
            base_payload_blake3_hex: payload_hex,
        },
        None => HistoricalBaseContext::None,
    };

    let mut impact = compute_impact_1hop(
        view,
        &seed_files,
        &req.explicit_seed_canonical_keys,
        &req.historical_base_seeds,
        hist_ctx,
        &policy.impact,
        true,
        is_dirty_overlay,
        aggregate_override,
    )?;

    let mem_ctx_view = MemorySessionView {
        session_authority: SessionVerificationAuthority::UnverifiedExternalEntrypoint,
        worktree_root,
        view,
        captured_digests,
        lookup_captured_digest: None,
        lookup_dirty_source: None,
        external_resolver,
        now_unix_secs: policy.now_unix_secs.map(|v| v as f64),
    };
    let mut memory = evaluate_memory_context(
        req.memory_db_path.as_deref(),
        &req.store_key,
        &candidate_files,
        &mem_ctx_view,
        &policy.memory,
    )?;

    let (total_trimmed, i_bytes, m_bytes) = enforce_combined_l4_budget(
        shortlist_bytes,
        &mut impact,
        &mut memory,
        policy.max_total_l4_dto_bytes,
    )?;

    let shortlist_clone = shortlist.clone();
    let total_bytes = L4_ENVELOPE_FIXED_BYTES
        .saturating_add(shortlist_bytes)
        .saturating_add(i_bytes)
        .saturating_add(m_bytes);

    Ok(L4Result {
        shortlist: shortlist_clone,
        impact,
        memory,
        accounting: L4ResourceAccounting {
            l4_envelope_fixed_bytes: L4_ENVELOPE_FIXED_BYTES,
            shortlist_logical_bytes: shortlist_bytes,
            impact_logical_bytes: i_bytes,
            memory_logical_bytes: m_bytes,
            total_l4_dto_bytes: total_bytes,
            max_total_l4_dto_bytes: policy.max_total_l4_dto_bytes,
            shortlist_preserved_unmodified: true,
            pre_clone_shortlist_gate_passed: true,
            total_budget_trimmed_optional_l4: total_trimmed,
        },
        provenance_verified: false,
        l4_limitations: L4_DOCUMENTED_LIMITATIONS.to_vec(),
    })
}

fn enforce_combined_l4_budget(
    shortlist_bytes: usize,
    impact: &mut L4ImpactResult,
    memory: &mut L4MemoryContext,
    max_total_l4_dto_bytes: usize,
) -> Result<(bool, usize, usize), L4Error> {
    let required_shortlist = L4_ENVELOPE_FIXED_BYTES.saturating_add(shortlist_bytes);
    let mut i_bytes = impact_result_logical_bytes(impact);
    let mut m_bytes = memory_context_logical_bytes(memory);
    let current_total = required_shortlist
        .saturating_add(i_bytes)
        .saturating_add(m_bytes);

    if current_total <= max_total_l4_dto_bytes {
        return Ok((false, i_bytes, m_bytes));
    }

    let remaining_for_l4 = max_total_l4_dto_bytes.saturating_sub(required_shortlist);
    let min_i = impact_diagnostics_logical_bytes(&impact.diagnostics);
    let min_m = memory_diagnostics_logical_bytes(&memory.diagnostics);

    if min_i.saturating_add(min_m) > remaining_for_l4 {
        return Err(L4Error::MandatoryShortlistExceedsTotalBudget {
            shortlist_bytes,
            envelope_bytes: L4_ENVELOPE_FIXED_BYTES,
            max_total_l4_dto_bytes,
        });
    }

    // Trim Memory advisories first to fit with minimal impact or share remaining headroom cleanly.
    let target_m = remaining_for_l4.saturating_sub(i_bytes).max(min_m);
    if m_bytes > target_m {
        enforce_memory_cap(memory, target_m, "max_total_l4_dto_bytes").map_err(|_| {
            L4Error::MandatoryShortlistExceedsTotalBudget {
                shortlist_bytes,
                envelope_bytes: L4_ENVELOPE_FIXED_BYTES,
                max_total_l4_dto_bytes,
            }
        })?;
        m_bytes = memory_context_logical_bytes(memory);
    }

    if i_bytes.saturating_add(m_bytes) > remaining_for_l4 {
        let target_i = remaining_for_l4.saturating_sub(m_bytes);
        enforce_impact_cap(impact, target_i, "max_total_l4_dto_bytes").map_err(|_| {
            L4Error::MandatoryShortlistExceedsTotalBudget {
                shortlist_bytes,
                envelope_bytes: L4_ENVELOPE_FIXED_BYTES,
                max_total_l4_dto_bytes,
            }
        })?;
        i_bytes = impact_result_logical_bytes(impact);
    }

    // Final invariant verification: shortlist untouched & total within cap.
    let _ = (
        impact_seed_logical_bytes,
        impact_relation_logical_bytes,
        historical_report_logical_bytes,
        validated_memory_advisory_logical_bytes,
    );

    if required_shortlist
        .saturating_add(i_bytes)
        .saturating_add(m_bytes)
        > max_total_l4_dto_bytes
    {
        return Err(L4Error::MandatoryShortlistExceedsTotalBudget {
            shortlist_bytes,
            envelope_bytes: L4_ENVELOPE_FIXED_BYTES,
            max_total_l4_dto_bytes,
        });
    }

    Ok((true, i_bytes, m_bytes))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocateResultOptionsBinding {
    pub goal: String,
    pub terms: Vec<String>,
    pub scope: Option<String>,
    pub top: usize,
    pub wide_limit: usize,
    pub deep_limit: usize,
    pub threshold: f64,
    pub detail: String,
    pub no_jev: bool,
    pub include_memory: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocateResultIdentityInputs {
    pub options: LocateResultOptionsBinding,
    pub applicability: SourceApplicabilitySnapshot,
    pub schema_version: u32,
    pub created_at: f64,
    pub expires_at: f64,
    pub actual_persisted_payload_blake3: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredApplicabilityBinding {
    pub schema_version: u32,
    pub worktree_root: String,
    pub branch: Option<String>,
    pub head_commit: Option<String>,
    pub dirty_files_digest: String,
    pub captured_files_digest: String,
    pub view_generation_id: String,
    pub payload_blake3: String,
    pub lang_mask: u64,
}

/// Compute full 256-bit `loc_<64hex>` Locate result identity binding options, applicability, schema, TTL & payload (`L5-RC06`).
pub fn compute_locate_result_id(inputs: &LocateResultIdentityInputs) -> String {
    let terms_joined = inputs.options.terms.join(",");
    let scope_str = inputs.options.scope.as_deref().unwrap_or("");
    let branch_str = inputs.applicability.branch.as_deref().unwrap_or("");
    let head_str = inputs.applicability.head_commit.as_deref().unwrap_or("");

    let top_b = (inputs.options.top as u64).to_le_bytes();
    let wide_b = (inputs.options.wide_limit as u64).to_le_bytes();
    let deep_b = (inputs.options.deep_limit as u64).to_le_bytes();
    let thresh_b = inputs.options.threshold.to_bits().to_le_bytes();
    let no_jev_b = [inputs.options.no_jev as u8];
    let inc_mem_b = [inputs.options.include_memory as u8];
    let schema_b = inputs.schema_version.to_le_bytes();
    let mask_b = inputs.applicability.lang_mask.to_le_bytes();
    let created_b = inputs.created_at.to_bits().to_le_bytes();
    let expires_b = inputs.expires_at.to_bits().to_le_bytes();

    let hex = priornoesis_core::framed_blake3_hex(&[
        (b"DOMAIN", b"jev_locate_result_v2"),
        (b"SCHEMA_VER", &schema_b),
        (b"GOAL", inputs.options.goal.as_bytes()),
        (b"TERMS", terms_joined.as_bytes()),
        (b"SCOPE", scope_str.as_bytes()),
        (b"TOP", &top_b),
        (b"WIDE_LIMIT", &wide_b),
        (b"DEEP_LIMIT", &deep_b),
        (b"THRESHOLD", &thresh_b),
        (b"DETAIL", inputs.options.detail.as_bytes()),
        (b"NO_JEV", &no_jev_b),
        (b"INCLUDE_MEM", &inc_mem_b),
        (b"WORKTREE_ROOT", inputs.applicability.worktree_root.as_bytes()),
        (b"WORKTREE_ID", inputs.applicability.worktree_id.as_bytes()),
        (b"BRANCH", branch_str.as_bytes()),
        (b"HEAD_COMMIT", head_str.as_bytes()),
        (b"DIRTY_DIGEST", inputs.applicability.dirty_files_digest.as_bytes()),
        (b"CAPTURED_DIGEST", inputs.applicability.captured_files_digest.as_bytes()),
        (b"VIEW_GEN_ID", inputs.applicability.view_generation_id.as_bytes()),
        (b"GRAPH_PAYLOAD_B3", inputs.applicability.payload_blake3.as_bytes()),
        (b"LANG_MASK", &mask_b),
        (b"CREATED_AT", &created_b),
        (b"EXPIRES_AT", &expires_b),
        (b"ARTIFACT_PAYLOAD_B3", inputs.actual_persisted_payload_blake3.as_bytes()),
    ]);
    format!("loc_{hex}")
}

/// Check stored Locate result applicability against TTL and live `SourceApplicabilitySnapshot`.
/// Returns exact drifted field names when stale/expired.
pub fn check_locate_result_applicability(
    stored: &StoredApplicabilityBinding,
    live: &SourceApplicabilitySnapshot,
    stored_created_at: f64,
    stored_expires_at: f64,
    now_secs: f64,
) -> Result<(), Vec<String>> {
    let mut drifted = Vec::new();
    if stored.schema_version != LOCATE_RESULT_SCHEMA_VERSION {
        drifted.push("schema_version".to_string());
    }
    if !stored_created_at.is_finite()
        || !stored_expires_at.is_finite()
        || now_secs >= stored_expires_at
        || (stored_expires_at - stored_created_at - LOCATE_RESULT_TTL_SECS).abs() > 1e-3
    {
        drifted.push("ttl_expired".to_string());
    }
    if stored.worktree_root != live.worktree_root {
        drifted.push("worktree_root".to_string());
    }
    if stored.branch != live.branch {
        drifted.push("branch".to_string());
    }
    if stored.head_commit != live.head_commit {
        drifted.push("head_commit".to_string());
    }
    if stored.dirty_files_digest != live.dirty_files_digest {
        drifted.push("dirty_files_digest".to_string());
    }
    if stored.captured_files_digest != live.captured_files_digest {
        drifted.push("captured_files_digest".to_string());
    }
    if stored.view_generation_id != live.view_generation_id {
        drifted.push("view_generation_id".to_string());
    }
    if stored.payload_blake3 != live.payload_blake3 {
        drifted.push("payload_blake3".to_string());
    }
    if stored.lang_mask != live.lang_mask {
        drifted.push("lang_mask".to_string());
    }
    if drifted.is_empty() {
        Ok(())
    } else {
        Err(drifted)
    }
}
