use clap::{Args, Subcommand, ValueEnum};
use priornoesis_core::git::{find_nearest_git_root, git_snapshot, read_git_head_oid_bytes, resolve_store_context, GitHeadOidResult};
use priornoesis_core::paths::{
    owner_private_temp_cache_dir, path_is_within_workspace_checked, resolve_path_fail_closed,
};
use priornoesis_core::{now_unix_secs, ExitCode};
use priornoesis_graph::{
    CommunityPeerStatus, DocstringScanStatus, GraphPublisher, ImpactCompletenessStatus,
    PublishError, PublishOptions,
};
use priornoesis_locate::{
    analyze_l4_verified, build_shortlist_verified_sealed, check_locate_result_applicability,
    compute_locate_result_id, evaluate_freshness_and_open, harvest_verified_from_session,
    judge_verified, rank_verified, FreshnessPolicy, FreshnessStateKind, GraphFreshnessState,
    HarvestBudgets, HarvestL3Policy, HarvestRequest, IncompatibleReason, JudgmentPolicy,
    JudgmentStatus, L4Policy, L4Request, L4Result, LocateResultIdentityInputs,
    LocateResultOptionsBinding, MemoryContextDiagnostics, MemoryPolicy, RankPolicy,
    RetrievalSummaryStatus, RetrievalVocabularyScope, ShortlistCandidate, ShortlistPolicy,
    SourceApplicabilitySnapshot, Stage0Session, StoredApplicabilityBinding, UnavailableReason,
    ValidatedMemoryAdvisory, HARD_MAX_SHORTLIST,
};
#[cfg(feature = "online")]
use priornoesis_locate::{JudgmentConfig, ProductionLocateJevAdapter, HARD_MAX_JUDGE_CANDIDATES};
use priornoesis_memory::recall::{
    bind_delivery_target_before_emission, commit_bound_delivery_receipts, BoundDeliveryTarget,
    DeliveredShardRef,
};
use priornoesis_memory::{
    compute_delivery_identity_v1, observe_memory_freshness_readonly, DeliveryAnchorIdentity,
    DeliveryIdentityInput, MemoryFreshnessReadResult, MemoryRevisionObservation,
    MEMORY_STATE_FINGERPRINT_PREFIX,
};
use priornoesis_storage::{
    compute_locate_payload_blake3, LocateArtifactError, LocateArtifactRecord, LockWaitBudget,
    StorageManager, LOCATE_ARTIFACT_TTL_SECS, MAX_LOCATE_ARTIFACT_BYTES,
};
use serde_json::{json, Value};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
#[cfg(feature = "online")]
use std::time::Duration;

#[derive(Args)]
pub struct LocateArgs {
    #[command(subcommand)]
    pub subcommand: Option<LocateSubcommand>,

    #[arg(long, default_value = ".", help = "Target repository or worktree path")]
    pub repo: PathBuf,
    #[arg(long, help = "Search goal description")]
    pub goal: Option<String>,
    #[arg(long, value_delimiter = ',', help = "Optional comma-separated terms")]
    pub terms: Vec<String>,
    #[arg(long, help = "Optional relative path prefix filter")]
    pub scope: Option<String>,
    #[arg(long, default_value_t = 6, help = "Target shortlist count (1..=64)")]
    pub top: usize,
    #[arg(long = "wide-limit", default_value_t = 40, help = "Stage 1 wide candidate cap (1..=200)")]
    pub wide_limit: usize,
    #[arg(long = "deep-limit", default_value_t = 10, help = "Stage 2 deep shortlist cap (1..=64)")]
    pub deep_limit: usize,
    #[arg(long, default_value_t = 0.32, help = "Score threshold metadata in [0.0, 1.0]")]
    pub threshold: f64,
    #[arg(long, value_enum, default_value_t = LocateDetail::Compact)]
    pub detail: LocateDetail,
    #[arg(long, help = "Emit structured JSON output")]
    pub json: bool,
    #[arg(long = "no-jev", help = "Disable JEV re-ranking and remain Stage-2 offline")]
    pub no_jev: bool,
    #[arg(long = "allow-build", help = "Explicitly allow building/refreshing graph inside external cache_dir (compat)")]
    pub allow_build: bool,
    #[arg(long = "no-build", help = "Disable default on-demand local graph build inside external cache_dir")]
    pub no_build: bool,
    #[arg(long = "include-memory", help = "Include L4 read-only WAL Memory advisories (compat)")]
    pub include_memory: bool,
    #[arg(long = "no-memory", help = "Suppress default-on L4 read-only WAL Memory advisories")]
    pub no_memory: bool,
    #[arg(long = "no-cache-result", help = "Skip persisting result into cache.sqlite")]
    pub no_cache_result: bool,
    #[arg(long = "delivery-session", help = "Explicit session ID for post-flush emission receipt tracking (same-scope hook dedup; does not prove host uptake)")]
    pub delivery_session: Option<String>,
    #[arg(long = "delivery-platform", help = "Platform name paired with --delivery-session for delivery receipt scoping")]
    pub delivery_platform: Option<String>,
    #[arg(long = "delivery-epoch", help = "Explicit non-negative compact epoch override for delivery receipt tracking")]
    pub delivery_epoch: Option<i64>,
}

#[derive(Subcommand)]
pub enum LocateSubcommand {
    /// Expand a cached Locate result by ID or unique >=8-hex prefix (0 network calls)
    Expand(ExpandArgs),
}

#[derive(Args)]
pub struct ExpandArgs {
    pub result_id: String,
    #[arg(long, default_value = ".", help = "Target repository or worktree path")]
    pub repo: PathBuf,
    #[arg(long, value_enum, help = "Cached section to expand")]
    pub section: ExpandSection,
    #[arg(long, help = "Emit structured JSON output")]
    pub json: bool,
    #[arg(
        long = "allow-stale",
        help = "Serve valid non-expired code/graph-drifted result marked non-current with 0 delivery receipts (cannot override RESULT_EXPIRED or Memory freshness failures)"
    )]
    pub allow_stale: bool,
    #[arg(long = "delivery-session", help = "Explicit session ID for post-flush emission receipt tracking (current memory/full only)")]
    pub delivery_session: Option<String>,
    #[arg(long = "delivery-platform", help = "Platform name paired with --delivery-session")]
    pub delivery_platform: Option<String>,
    #[arg(long = "delivery-epoch", help = "Explicit non-negative compact epoch override")]
    pub delivery_epoch: Option<i64>,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LocateDetail {
    Brief,
    Compact,
    Impact,
    Full,
}

impl LocateDetail {
    fn as_str(self) -> &'static str {
        match self {
            Self::Brief => "brief",
            Self::Compact => "compact",
            Self::Impact => "impact",
            Self::Full => "full",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExpandSection {
    Impact,
    Callers,
    Deps,
    Tests,
    Peers,
    Memory,
    Full,
}

impl ExpandSection {
    fn as_str(self) -> &'static str {
        match self {
            Self::Impact => "impact",
            Self::Callers => "callers",
            Self::Deps => "deps",
            Self::Tests => "tests",
            Self::Peers => "peers",
            Self::Memory => "memory",
            Self::Full => "full",
        }
    }
}

#[cfg_attr(not(feature = "online"), allow(dead_code))]
pub struct LocateRuntimeOpts {
    pub offline: bool,
    pub key_file: Option<PathBuf>,
    pub provider: Option<String>,
    pub base_url: Option<String>,
    pub timeout_secs: f64,
}

pub fn handle_locate(args: LocateArgs, rt: LocateRuntimeOpts) -> ExitCode {
    match args.subcommand {
        Some(LocateSubcommand::Expand(exp)) => cmd_expand(exp),
        None => cmd_locate(args, rt),
    }
}

fn emit_cli_error(json_mode: bool, code: &str, msg: &str, exit: ExitCode) -> ExitCode {
    if json_mode {
        let s = json!({
            "ok": false,
            "error_code": code,
            "message": msg,
        });
        let stdout = std::io::stdout();
        let mut w = BufWriter::new(stdout.lock());
        let _ = writeln!(w, "{s}");
        let _ = w.flush();
    } else {
        eprintln!("{code}: {msg}");
    }
    exit
}

/// Write rendered payload and flush completely to stdout BEFORE invoking optional delivery receipt commit.
fn write_flush_and_maybe_commit<W: Write, F: FnOnce()>(
    writer: &mut W,
    bytes: &[u8],
    commit_fn: F,
) -> ExitCode {
    if writer.write_all(bytes).is_err() {
        return ExitCode::TransientError;
    }
    if writer.flush().is_err() {
        return ExitCode::TransientError;
    }
    commit_fn();
    ExitCode::Ok
}

const BRIEF_EXPAND_SECTIONS: [&str; 7] = [
    "impact", "callers", "deps", "tests", "peers", "memory", "full",
];

#[derive(Debug, Clone)]
struct BriefStatus {
    provenance_verified: bool,
    freshness: FreshnessStateKind,
    retrieval_completeness: RetrievalSummaryStatus,
    judgment_status: &'static str,
    judgment_fallback_used: bool,
    shortlist_truncated: bool,
    anchors_may_be_omitted: bool,
    retrieval_saturated_or_truncated: bool,
    core_capability_unavailable: bool,
    partial_parse_or_topology: bool,
    optional_metadata_trimmed: bool,
    unverified_external: bool,
    memory_status: String,
    range_mode: &'static str,
}

#[derive(Debug, Clone)]
struct BriefRetrievalQualifications {
    vocabulary_scope: RetrievalVocabularyScope,
    exhaustive_repository_source_search: bool,
    capability_unavailable: bool,
    optional_metadata_unavailable: bool,
    unsupported_capabilities: Vec<&'static str>,
    docstring_scan_status: DocstringScanStatus,
    scope_filter_applied_post_fetch: bool,
    partition_floor_reduced_by_pinned_precedence: bool,
    empty_is_not_proof_of_absence: bool,
    empty_is_not_proof_of_source_absence: bool,
    empty_is_not_proof_of_indexed_absence: bool,
}

#[derive(Debug, Clone)]
struct BriefCandidate {
    index: usize,
    rel_path: String,
    tier: priornoesis_locate::RankTier,
    source: priornoesis_locate::CandidateSource,
    /// Brief v1 is strictly path-only (`None` / `null`); never claims absence of symbols.
    range: Option<(u32, u32)>,
    limitations: Vec<String>,
}

#[derive(Debug, Clone)]
struct BriefImpactCounts {
    observed_only: bool,
    max_hops: usize,
    seeds: usize,
    callers: usize,
    deps: usize,
    tests: usize,
    peers: usize,
    peer_status: Option<CommunityPeerStatus>,
    completeness_status: ImpactCompletenessStatus,
    truncated_by_budget: bool,
    incoming_may_miss_unresolved_external_callers: bool,
    empty_is_not_proof_of_source_absence: bool,
}

#[derive(Debug, Clone)]
struct BriefMemorySection {
    enabled: bool,
    status: String,
    advisory_count: usize,
    advisories: Vec<Value>,
    diagnostics: Option<Value>,
}

#[derive(Debug, Clone)]
struct BriefExpandSection {
    available: bool,
    result_id: Option<String>,
    sections: Vec<&'static str>,
    command_template: Option<String>,
    retention_seconds: Option<u64>,
    expires_at: Option<f64>,
}

#[derive(Debug, Clone)]
struct BriefProjection {
    ok: bool,
    result_id: String,
    short_id: String,
    schema_version: u32,
    cache_persisted: bool,
    detail: &'static str,
    status: BriefStatus,
    retrieval_qualifications: BriefRetrievalQualifications,
    warnings: Vec<String>,
    candidates: Vec<BriefCandidate>,
    impact_counts: BriefImpactCounts,
    memory: BriefMemorySection,
    expand: BriefExpandSection,
}

fn judgment_status_tag(status: &JudgmentStatus) -> &'static str {
    match status {
        JudgmentStatus::Applied { .. } => "applied",
        JudgmentStatus::SkippedOfflinePolicy => "skipped_offline_policy",
        JudgmentStatus::SkippedTrivialExactIdentity => "skipped_trivial_exact_identity",
        JudgmentStatus::SkippedNoNonPinnedCandidates => "skipped_no_non_pinned_candidates",
        JudgmentStatus::SkippedRequestBudgetExceeded => "skipped_request_budget_exceeded",
        JudgmentStatus::SkippedNoBackend => "skipped_no_backend",
        JudgmentStatus::FallbackBackendError { .. } => "fallback_backend_error",
        JudgmentStatus::RejectedUnknownIds { .. } => "rejected_unknown_ids",
        JudgmentStatus::RejectedInvalidPayload => "rejected_invalid_payload",
        JudgmentStatus::FallbackRefusal { .. } => "fallback_refusal",
    }
}

fn brief_candidate_limitations(c: &ShortlistCandidate) -> Vec<String> {
    let mut lims = Vec::new();
    if c.source == priornoesis_locate::CandidateSource::UnverifiedExternal {
        lims.push("unverified_external_source".to_string());
    }
    match &c.file_capability {
        Some(fc) => {
            if fc.parse_status != "ok" {
                lims.push(format!("parse_status={}", fc.parse_status));
            }
            if fc.symbol_resolution == "unavailable" {
                lims.push("symbol_resolution=unavailable".to_string());
            }
            if matches!(fc.call_graph.as_str(), "unavailable" | "pending_2a3") {
                lims.push(format!("call_graph={}", fc.call_graph));
            }
            if fc.unresolved_references > 0 {
                lims.push(format!("unresolved_references={}", fc.unresolved_references));
            }
        }
        None => {
            lims.push("file_capability_unavailable".to_string());
        }
    }
    lims
}

fn brief_load_truncation_tags(d: &MemoryContextDiagnostics) -> Vec<&'static str> {
    let ld = &d.load_diagnostics;
    let mut tags = Vec::new();
    if ld.candidates_truncated_pre_query {
        tags.push("candidates_truncated_pre_query");
    }
    if ld.shard_rows_truncated {
        tags.push("shard_rows_truncated");
    }
    if ld.relevant_rows_skipped_by_byte_or_malformed_filter {
        tags.push("relevant_rows_skipped_by_byte_or_malformed_filter");
    }
    if ld.per_shard_anchors_truncated {
        tags.push("per_shard_anchors_truncated");
    }
    if ld.total_anchors_truncated {
        tags.push("total_anchors_truncated");
    }
    if ld.relevant_anchors_skipped_by_byte_or_malformed_filter {
        tags.push("relevant_anchors_skipped_by_byte_or_malformed_filter");
    }
    if ld.per_shard_links_truncated {
        tags.push("per_shard_links_truncated");
    }
    if ld.total_links_truncated {
        tags.push("total_links_truncated");
    }
    if ld.relevant_links_skipped_by_byte_or_malformed_filter {
        tags.push("relevant_links_skipped_by_byte_or_malformed_filter");
    }
    if ld.conflict_partners_truncated {
        tags.push("conflict_partners_truncated");
    }
    if ld.truncated_by_budget_or_malformed {
        tags.push("truncated_by_budget_or_malformed");
    }
    tags
}

fn project_brief_advisory(adv: &ValidatedMemoryAdvisory) -> Value {
    let anchors: Vec<Value> = adv
        .anchors
        .iter()
        .map(|anc| {
            json!({
                "anchor_id": anc.anchor_id,
                "file_path": anc.file_path,
                "symbol_name": anc.symbol_name,
                "canonical_key": anc.canonical_key,
                "last_state_in_db": anc.last_state_in_db,
                "verified_state": anc.verified_state,
                "session_coherence": anc.session_coherence,
                "verification_quality": anc.verification_quality,
            })
        })
        .collect();
    let v = &adv.validation;
    json!({
        "store_key": adv.store_key,
        "shard_id": adv.shard_id,
        "kind_raw": adv.kind_raw,
        "scope_raw": adv.scope_raw,
        "trust_raw": adv.trust_raw,
        "status_raw": adv.status_raw,
        "source_commit": adv.source_commit,
        "recorded_branch": adv.recorded_branch,
        "statement": adv.statement,
        "evidence_raw": adv.evidence_raw,
        "evidence_meta_json": adv.evidence_meta_json,
        "anchor_display": adv.anchor_display,
        "anchors": anchors,
        "links": adv.links,
        "conflict_partners": adv.conflict_partners,
        "validation": {
            "store_access": v.store_access,
            "session_coherence": v.session_coherence,
            "resolver_authority": v.resolver_authority,
            "anchor_verification_quality": v.anchor_verification_quality,
            "anchor_state": v.anchor_state,
            "applicability": v.applicability,
            "git_ancestry": v.git_ancestry,
            "technical_evidence": v.technical_evidence,
            "human_authority": v.human_authority,
            "binding_authority_granted": v.binding_authority_granted,
            "semantic_consistency": v.semantic_consistency,
            "decay": {
                "age_days": v.decay.age_days,
                "rounded_weight": v.decay.rounded_weight,
                "clamped_future_skew": v.decay.clamped_future_skew,
                "corroboration_refresh_suspect": v.decay.corroboration_refresh_suspect,
                "below_threshold": v.decay.below_threshold,
                "suppression_reason": v.decay.suppression_reason,
            },
            "influence_state": v.influence_state,
            "may_override_graph": v.may_override_graph,
            "reason_codes": v.reason_codes,
            "caveats": v.caveats,
        },
    })
}

fn project_brief_memory_diagnostics(d: &MemoryContextDiagnostics) -> Value {
    json!({
        "status": d.status,
        "status_reason": d.status_reason,
        "truncated_by_dto_budget": d.truncated_by_dto_budget,
        "anchor_source_budget_rejections": d.anchor_source_budget_rejections,
        "load_truncated_or_skipped": d.load_diagnostics.truncated_by_budget_or_malformed,
        "load_truncations": brief_load_truncation_tags(d),
        "notes": d.notes,
    })
}

fn quote_brief_repo_arg(repo: &Path) -> String {
    let raw = repo.to_string_lossy();
    if raw.is_empty() {
        return "''".to_string();
    }
    if raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':'))
    {
        return raw.into_owned();
    }
    if raw.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n')) {
        let mut out = String::from("$'");
        for ch in raw.chars() {
            match ch {
                '\0' => out.push_str("\\0"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\\' => out.push_str("\\\\"),
                '\'' => out.push_str("\\'"),
                c => out.push(c),
            }
        }
        out.push('\'');
        return out;
    }
    let mut out = String::with_capacity(raw.len() + 8);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

#[allow(clippy::too_many_arguments)]
fn build_brief_projection(
    repo_arg: &Path,
    result_id: &str,
    cache_persisted: bool,
    expires_at: f64,
    freshness: FreshnessStateKind,
    effective_memory: bool,
    base_warnings: &[String],
    l4_res: &L4Result,
) -> BriefProjection {
    let comp = &l4_res.shortlist.completeness;
    let sl_diag = &l4_res.shortlist.diagnostics;
    let mem_status_str = if effective_memory {
        serde_json::to_value(l4_res.memory.diagnostics.status)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| format!("{:?}", l4_res.memory.diagnostics.status))
    } else {
        "disabled_by_flag".to_string()
    };

    let mut warnings = base_warnings.to_vec();
    if sl_diag.optional_metadata_trimmed {
        warnings.push(
            "OPTIONAL_METADATA_TRIMMED: Stage-2 context byte budget trimmed optional candidate metadata; inspect candidate files directly."
                .to_string(),
        );
    }
    if comp.partial_parse_or_topology {
        warnings.push(
            "PARTIAL_PARSE_OR_TOPOLOGY: partial parse or incomplete topology observed within candidate scope."
                .to_string(),
        );
    }
    if sl_diag.shortlist_truncated_by_budget {
        warnings.push(
            "SHORTLIST_TRUNCATED_BY_BUDGET: non-pinned candidate list capped by Stage-2 context byte budget."
                .to_string(),
        );
    }
    if !l4_res.provenance_verified || comp.unverified_external {
        warnings.push(
            "UNVERIFIED_EXTERNAL_PROVENANCE: results originate from an unverified external graph view."
                .to_string(),
        );
    }
    if comp.upstream_saturated_or_truncated || comp.downstream_truncated {
        warnings.push(
            "RETRIEVAL_SATURATED_OR_TRUNCATED: candidate harvest hit upstream or downstream bounds; absence of candidates is not proof of absence."
                .to_string(),
        );
    }

    let candidates: Vec<BriefCandidate> = l4_res
        .shortlist
        .shortlist
        .iter()
        .enumerate()
        .map(|(index, c)| BriefCandidate {
            index,
            rel_path: c.rel_path.clone(),
            tier: c.tier,
            source: c.source,
            range: None,
            limitations: brief_candidate_limitations(c),
        })
        .collect();

    let advisories: Vec<Value> = if effective_memory {
        l4_res
            .memory
            .advisories
            .iter()
            .map(project_brief_advisory)
            .collect()
    } else {
        Vec::new()
    };

    let memory_diagnostics = if effective_memory {
        Some(project_brief_memory_diagnostics(&l4_res.memory.diagnostics))
    } else {
        None
    };

    let expand = if cache_persisted {
        BriefExpandSection {
            available: true,
            result_id: Some(result_id.to_string()),
            sections: BRIEF_EXPAND_SECTIONS.to_vec(),
            command_template: Some(format!(
                "priornoesis locate expand {result_id} --repo {} --section <SECTION>",
                quote_brief_repo_arg(repo_arg)
            )),
            retention_seconds: Some(LOCATE_ARTIFACT_TTL_SECS as u64),
            expires_at: Some(expires_at),
        }
    } else {
        BriefExpandSection {
            available: false,
            result_id: None,
            sections: Vec::new(),
            command_template: None,
            retention_seconds: None,
            expires_at: None,
        }
    };

    BriefProjection {
        ok: true,
        result_id: result_id.to_string(),
        short_id: result_id[..12.min(result_id.len())].to_string(),
        schema_version: priornoesis_locate::LOCATE_RESULT_SCHEMA_VERSION,
        cache_persisted,
        detail: "brief",
        status: BriefStatus {
            provenance_verified: l4_res.provenance_verified,
            freshness,
            retrieval_completeness: comp.summary,
            judgment_status: judgment_status_tag(&l4_res.shortlist.judgment.status),
            judgment_fallback_used: l4_res.shortlist.judgment.fallback_used,
            shortlist_truncated: sl_diag.shortlist_truncated_by_budget,
            anchors_may_be_omitted: sl_diag.optional_metadata_trimmed || comp.partial_parse_or_topology,
            retrieval_saturated_or_truncated: comp.upstream_saturated_or_truncated
                || comp.downstream_truncated,
            core_capability_unavailable: comp.core_capability_unavailable,
            partial_parse_or_topology: comp.partial_parse_or_topology,
            optional_metadata_trimmed: sl_diag.optional_metadata_trimmed,
            unverified_external: comp.unverified_external,
            memory_status: mem_status_str,
            range_mode: "path_only_v1",
        },
        retrieval_qualifications: BriefRetrievalQualifications {
            vocabulary_scope: comp.vocabulary_scope,
            exhaustive_repository_source_search: comp.exhaustive_repository_source_search,
            capability_unavailable: comp.capability_unavailable,
            optional_metadata_unavailable: comp.optional_metadata_unavailable,
            unsupported_capabilities: comp.unsupported_capabilities.clone(),
            docstring_scan_status: comp.docstring_coverage.status,
            scope_filter_applied_post_fetch: comp.scope_filter_applied_post_fetch,
            partition_floor_reduced_by_pinned_precedence: comp
                .partition_floor_reduced_by_pinned_precedence,
            empty_is_not_proof_of_absence: comp.empty_is_not_proof_of_absence,
            empty_is_not_proof_of_source_absence: comp.empty_is_not_proof_of_source_absence,
            empty_is_not_proof_of_indexed_absence: comp.empty_is_not_proof_of_indexed_absence,
        },
        warnings,
        candidates,
        impact_counts: BriefImpactCounts {
            observed_only: true,
            max_hops: l4_res.impact.diagnostics.recursive_traversal_hops_max,
            seeds: l4_res.impact.seeds.len(),
            callers: l4_res.impact.incoming_relations.len(),
            deps: l4_res.impact.outgoing_relations.len(),
            tests: l4_res.impact.linked_tests.len(),
            peers: l4_res.impact.community_peers.len(),
            peer_status: l4_res.impact.peer_status,
            completeness_status: l4_res.impact.diagnostics.completeness_status,
            truncated_by_budget: l4_res.impact.diagnostics.truncated_by_budget,
            incoming_may_miss_unresolved_external_callers: l4_res
                .impact
                .diagnostics
                .incoming_may_miss_unresolved_external_callers,
            empty_is_not_proof_of_source_absence: l4_res
                .impact
                .diagnostics
                .empty_is_not_proof_of_source_absence,
        },
        memory: BriefMemorySection {
            enabled: effective_memory,
            status: if effective_memory {
                serde_json::to_value(l4_res.memory.diagnostics.status)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_string))
                    .unwrap_or_else(|| format!("{:?}", l4_res.memory.diagnostics.status))
            } else {
                "disabled_by_flag".to_string()
            },
            advisory_count: advisories.len(),
            advisories,
            diagnostics: memory_diagnostics,
        },
        expand,
    }
}

impl BriefProjection {
    fn to_json_value(&self) -> Value {
        let candidates_json: Vec<Value> = self
            .candidates
            .iter()
            .map(|c| {
                let range_val = match c.range {
                    Some((start_line, end_line)) => {
                        json!({ "start_line": start_line, "end_line": end_line })
                    }
                    None => Value::Null,
                };
                json!({
                    "index": c.index,
                    "rel_path": c.rel_path,
                    "tier": c.tier,
                    "source": c.source,
                    "range": range_val,
                    "limitations": c.limitations,
                })
            })
            .collect();

        json!({
            "ok": self.ok,
            "result_id": self.result_id,
            "short_id": self.short_id,
            "schema_version": self.schema_version,
            "cache_persisted": self.cache_persisted,
            "detail": self.detail,
            "status": {
                "provenance_verified": self.status.provenance_verified,
                "freshness": self.status.freshness,
                "retrieval_completeness": self.status.retrieval_completeness,
                "judgment_status": self.status.judgment_status,
                "judgment_fallback_used": self.status.judgment_fallback_used,
                "shortlist_truncated": self.status.shortlist_truncated,
                "anchors_may_be_omitted": self.status.anchors_may_be_omitted,
                "retrieval_saturated_or_truncated": self.status.retrieval_saturated_or_truncated,
                "core_capability_unavailable": self.status.core_capability_unavailable,
                "partial_parse_or_topology": self.status.partial_parse_or_topology,
                "optional_metadata_trimmed": self.status.optional_metadata_trimmed,
                "unverified_external": self.status.unverified_external,
                "memory_status": self.status.memory_status,
                "range_mode": self.status.range_mode,
            },
            "retrieval_qualifications": {
                "vocabulary_scope": self.retrieval_qualifications.vocabulary_scope,
                "exhaustive_repository_source_search": self.retrieval_qualifications.exhaustive_repository_source_search,
                "capability_unavailable": self.retrieval_qualifications.capability_unavailable,
                "optional_metadata_unavailable": self.retrieval_qualifications.optional_metadata_unavailable,
                "unsupported_capabilities": self.retrieval_qualifications.unsupported_capabilities,
                "docstring_scan_status": self.retrieval_qualifications.docstring_scan_status,
                "scope_filter_applied_post_fetch": self.retrieval_qualifications.scope_filter_applied_post_fetch,
                "partition_floor_reduced_by_pinned_precedence": self.retrieval_qualifications.partition_floor_reduced_by_pinned_precedence,
                "empty_is_not_proof_of_absence": self.retrieval_qualifications.empty_is_not_proof_of_absence,
                "empty_is_not_proof_of_source_absence": self.retrieval_qualifications.empty_is_not_proof_of_source_absence,
                "empty_is_not_proof_of_indexed_absence": self.retrieval_qualifications.empty_is_not_proof_of_indexed_absence,
            },
            "warnings": self.warnings,
            "candidates": candidates_json,
            "impact_counts": {
                "observed_only": self.impact_counts.observed_only,
                "max_hops": self.impact_counts.max_hops,
                "seeds": self.impact_counts.seeds,
                "callers": self.impact_counts.callers,
                "deps": self.impact_counts.deps,
                "tests": self.impact_counts.tests,
                "peers": self.impact_counts.peers,
                "peer_status": self.impact_counts.peer_status,
                "completeness_status": self.impact_counts.completeness_status,
                "truncated_by_budget": self.impact_counts.truncated_by_budget,
                "incoming_may_miss_unresolved_external_callers": self.impact_counts.incoming_may_miss_unresolved_external_callers,
                "empty_is_not_proof_of_source_absence": self.impact_counts.empty_is_not_proof_of_source_absence,
            },
            "memory": {
                "enabled": self.memory.enabled,
                "status": self.memory.status,
                "advisory_count": self.memory.advisory_count,
                "advisories": self.memory.advisories,
                "diagnostics": self.memory.diagnostics,
            },
            "expand": {
                "available": self.expand.available,
                "result_id": self.expand.result_id,
                "sections": self.expand.sections,
                "command_template": self.expand.command_template,
                "retention_seconds": self.expand.retention_seconds,
                "expires_at": self.expand.expires_at,
            },
        })
    }
}

fn render_brief_text(proj: &BriefProjection) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "LOCATE_OK | id={} | short_id={} | cached={} | detail={} | candidates={} | advisories={}",
        proj.result_id,
        proj.short_id,
        proj.cache_persisted,
        proj.detail,
        proj.candidates.len(),
        proj.memory.advisory_count
    ));

    let freshness_s = serde_json::to_value(proj.status.freshness)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{:?}", proj.status.freshness));
    let retrieval_s = serde_json::to_value(proj.status.retrieval_completeness)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{:?}", proj.status.retrieval_completeness));

    lines.push(format!(
        "  status: freshness={} provenance_verified={} retrieval={} judgment={} fallback={} shortlist_truncated={} anchors_may_be_omitted={} retrieval_saturated={} core_unavailable={} partial_parse={} metadata_trimmed={} unverified_external={} memory_status={} range_mode={}",
        freshness_s,
        proj.status.provenance_verified,
        retrieval_s,
        proj.status.judgment_status,
        proj.status.judgment_fallback_used,
        proj.status.shortlist_truncated,
        proj.status.anchors_may_be_omitted,
        proj.status.retrieval_saturated_or_truncated,
        proj.status.core_capability_unavailable,
        proj.status.partial_parse_or_topology,
        proj.status.optional_metadata_trimmed,
        proj.status.unverified_external,
        proj.status.memory_status,
        proj.status.range_mode,
    ));

    let vocab_s = serde_json::to_value(proj.retrieval_qualifications.vocabulary_scope)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{:?}", proj.retrieval_qualifications.vocabulary_scope));
    let doc_scan_s = serde_json::to_value(proj.retrieval_qualifications.docstring_scan_status)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{:?}", proj.retrieval_qualifications.docstring_scan_status));
    let unsup_s = serde_json::to_string(&proj.retrieval_qualifications.unsupported_capabilities)
        .unwrap_or_else(|_| "[]".to_string());
    lines.push(format!(
        "  retrieval_qualifications: vocabulary_scope={} exhaustive_source_search={} capability_unavailable={} optional_metadata_unavailable={} unsupported_capabilities={} docstring_scan={} post_fetch_scope_filter={} partition_floor_reduced={} empty_not_proof_of_absence={} empty_not_proof_of_source_absence={} empty_not_proof_of_indexed_absence={}",
        vocab_s,
        proj.retrieval_qualifications.exhaustive_repository_source_search,
        proj.retrieval_qualifications.capability_unavailable,
        proj.retrieval_qualifications.optional_metadata_unavailable,
        unsup_s,
        doc_scan_s,
        proj.retrieval_qualifications.scope_filter_applied_post_fetch,
        proj.retrieval_qualifications.partition_floor_reduced_by_pinned_precedence,
        proj.retrieval_qualifications.empty_is_not_proof_of_absence,
        proj.retrieval_qualifications.empty_is_not_proof_of_source_absence,
        proj.retrieval_qualifications.empty_is_not_proof_of_indexed_absence,
    ));

    for w in &proj.warnings {
        lines.push(format!(
            "  warning: {}",
            serde_json::to_string(w).unwrap_or_default()
        ));
    }

    for c in &proj.candidates {
        let src_s = serde_json::to_value(c.source)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| format!("{:?}", c.source));
        let path_q = serde_json::to_string(&c.rel_path).unwrap_or_default();
        let range_s = match c.range {
            Some((s, e)) => format!("L{s}-L{e}"),
            None => "none".to_string(),
        };
        if c.limitations.is_empty() {
            lines.push(format!(
                "  [{}] path={} tier={:?} source={} range={}",
                c.index, path_q, c.tier, src_s, range_s
            ));
        } else {
            let lim_q = serde_json::to_string(&c.limitations).unwrap_or_default();
            lines.push(format!(
                "  [{}] path={} tier={:?} source={} range={} limitations={}",
                c.index, path_q, c.tier, src_s, range_s, lim_q
            ));
        }
    }

    let peer_status_s = match proj.impact_counts.peer_status {
        Some(ps) => serde_json::to_value(ps)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| format!("{ps:?}")),
        None => "null".to_string(),
    };
    let comp_s = serde_json::to_value(proj.impact_counts.completeness_status)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{:?}", proj.impact_counts.completeness_status));

    lines.push(format!(
        "  impact_counts: observed_only={} max_hops={} seeds={} callers={} deps={} tests={} peers={} peer_status={} completeness={} truncated={} unresolved_incoming_possible={} empty_not_proof_of_absence={}",
        proj.impact_counts.observed_only,
        proj.impact_counts.max_hops,
        proj.impact_counts.seeds,
        proj.impact_counts.callers,
        proj.impact_counts.deps,
        proj.impact_counts.tests,
        proj.impact_counts.peers,
        peer_status_s,
        comp_s,
        proj.impact_counts.truncated_by_budget,
        proj.impact_counts.incoming_may_miss_unresolved_external_callers,
        proj.impact_counts.empty_is_not_proof_of_source_absence,
    ));

    if !proj.memory.enabled {
        lines.push("  memory: enabled=false status=disabled_by_flag advisories=0".to_string());
    } else if let Some(ref diag) = proj.memory.diagnostics {
        let reason_q = serde_json::to_string(
            diag.get("status_reason")
                .and_then(|v| v.as_str())
                .unwrap_or(""),
        )
        .unwrap_or_default();
        let truncs_q = diag
            .get("load_truncations")
            .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "[]".to_string()))
            .unwrap_or_else(|| "[]".to_string());
        lines.push(format!(
            "  memory: enabled=true status={} advisories={} truncated_dto={} budget_rejections={} load_truncated={} load_truncations={} reason={}",
            proj.memory.status,
            proj.memory.advisory_count,
            diag.get("truncated_by_dto_budget")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            diag.get("anchor_source_budget_rejections")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            diag.get("load_truncated_or_skipped")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            truncs_q,
            reason_q,
        ));
        if let Some(notes) = diag.get("notes").and_then(|v| v.as_array()) {
            for note in notes {
                if let Some(ns) = note.as_str() {
                    lines.push(format!(
                        "  memory_note: {}",
                        serde_json::to_string(ns).unwrap_or_default()
                    ));
                }
            }
        }
        for adv in &proj.memory.advisories {
            lines.push(format!(
                "  memory_advisory: {}",
                serde_json::to_string(adv).unwrap_or_default()
            ));
        }
    }

    if proj.expand.available {
        let cmd_q = serde_json::to_string(
            proj.expand.command_template.as_deref().unwrap_or(""),
        )
        .unwrap_or_default();
        let exp_s = proj
            .expand
            .expires_at
            .map(|v| format!("{v:.3}"))
            .unwrap_or_else(|| "null".to_string());
        lines.push(format!(
            "  expand: available=true retention_seconds={} expires_at={} sections={} command={}",
            proj.expand.retention_seconds.unwrap_or(0),
            exp_s,
            proj.expand.sections.join(","),
            cmd_q,
        ));
    } else {
        lines.push("  expand: available=false".to_string());
    }

    format!("{}\n", lines.join("\n"))
}

fn validate_locate_flags(args: &LocateArgs) -> Result<String, (&'static str, String)> {
    if args.allow_build && args.no_build {
        return Err((
            "INVALID_FLAG_COMBINATION",
            "Conflicting flags: --allow-build cannot be combined with --no-build.".to_string(),
        ));
    }
    if args.include_memory && args.no_memory {
        return Err((
            "INVALID_FLAG_COMBINATION",
            "Conflicting flags: --include-memory cannot be combined with --no-memory.".to_string(),
        ));
    }
    let goal = args
        .goal
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                "BAD_REQUEST",
                "Missing required non-empty --goal for `priornoesis locate`.".to_string(),
            )
        })?
        .to_string();
    if !(1..=HARD_MAX_SHORTLIST).contains(&args.top) {
        return Err((
            "BAD_REQUEST",
            format!("--top ({}) must be in 1..={HARD_MAX_SHORTLIST}", args.top),
        ));
    }
    if !(1..=200).contains(&args.wide_limit) {
        return Err((
            "BAD_REQUEST",
            format!("--wide-limit ({}) must be in 1..=200", args.wide_limit),
        ));
    }
    if !(1..=HARD_MAX_SHORTLIST).contains(&args.deep_limit) {
        return Err((
            "BAD_REQUEST",
            format!(
                "--deep-limit ({}) must be in 1..={HARD_MAX_SHORTLIST}",
                args.deep_limit
            ),
        ));
    }
    if !args.threshold.is_finite() || !(0.0..=1.0).contains(&args.threshold) {
        return Err((
            "BAD_REQUEST",
            format!(
                "--threshold ({}) must be finite in [0.0, 1.0]",
                args.threshold
            ),
        ));
    }
    Ok(goal)
}

#[cfg(unix)]
fn verify_private_cache_dir_stat(
    expected_uid: u32,
    is_symlink: bool,
    actual_uid: u32,
    mode: u32,
) -> Result<(), &'static str> {
    if is_symlink || actual_uid != expected_uid || (mode & 0o777) != 0o700 {
        return Err("INSECURE_CACHE_DIR");
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_private_temp_cache_dir_secure(
    path: &Path,
    create_if_missing: bool,
) -> Result<(), (&'static str, String)> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let expected_uid = priornoesis_core::paths::current_euid();
    match std::fs::symlink_metadata(path) {
        Ok(md) => {
            verify_private_cache_dir_stat(
                expected_uid,
                md.file_type().is_symlink(),
                md.uid(),
                md.mode(),
            )
            .map_err(|code| {
                (
                    code,
                    format!(
                        "Refusing insecure temporary cache directory '{}': mode={:o}, uid={}, symlink={}",
                        path.display(),
                        md.mode() & 0o777,
                        md.uid(),
                        md.file_type().is_symlink()
                    ),
                )
            })?;
            if !md.is_dir() {
                return Err((
                    "INSECURE_CACHE_DIR",
                    format!("Private temp cache path '{}' is not a directory", path.display()),
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !create_if_missing {
                return Ok(());
            }
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|pe| {
                    (
                        "INSECURE_CACHE_DIR",
                        format!("Failed creating parent temp cache dir '{}': {pe}", parent.display()),
                    )
                })?;
            }
            match std::fs::DirBuilder::new().mode(0o700).create(path) {
                Ok(()) => {}
                Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(ce) => {
                    return Err((
                        "INSECURE_CACHE_DIR",
                        format!("Failed creating private temp cache dir '{}': {ce}", path.display()),
                    ));
                }
            }
            let md = std::fs::symlink_metadata(path).map_err(|se| {
                (
                    "INSECURE_CACHE_DIR",
                    format!("Failed stating private temp cache dir '{}': {se}", path.display()),
                )
            })?;
            verify_private_cache_dir_stat(
                expected_uid,
                md.file_type().is_symlink(),
                md.uid(),
                md.mode(),
            )
            .map_err(|code| {
                (
                    code,
                    format!(
                        "Refusing insecure temporary cache directory '{}' after create: mode={:o}, uid={}, symlink={}",
                        path.display(),
                        md.mode() & 0o777,
                        md.uid(),
                        md.file_type().is_symlink()
                    ),
                )
            })?;
            if !md.is_dir() {
                return Err((
                    "INSECURE_CACHE_DIR",
                    format!("Private temp cache path '{}' is not a directory", path.display()),
                ));
            }
            Ok(())
        }
        Err(e) => Err((
            "INSECURE_CACHE_DIR",
            format!("Cannot stat private temp cache dir '{}': {e}", path.display()),
        )),
    }
}

#[cfg(not(unix))]
fn ensure_private_temp_cache_dir_secure(
    path: &Path,
    create_if_missing: bool,
) -> Result<(), (&'static str, String)> {
    if create_if_missing {
        std::fs::create_dir_all(path).map_err(|e| {
            (
                "INSECURE_CACHE_DIR",
                format!("Failed creating private temp cache dir '{}': {e}", path.display()),
            )
        })?;
    }
    Ok(())
}

fn sqlite_sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn check_path_outside_workspace(
    label: &str,
    path: &Path,
    canonical_repo: &Path,
    online_prefix: &str,
) -> Result<(), (&'static str, String)> {
    match path_is_within_workspace_checked(path, canonical_repo) {
        Ok(false) => Ok(()),
        Ok(true) => Err((
            "IN_REPO_CACHE_BLOCKED",
            format!(
                "Refusing {online_prefix}{label} '{}' inside workspace '{}'",
                path.display(),
                canonical_repo.display()
            ),
        )),
        Err(e) => Err((
            "IN_REPO_CACHE_BLOCKED",
            format!(
                "Fail-closed blocking {online_prefix}{label} '{}' inside workspace '{}' after path resolution error: {e}",
                path.display(),
                canonical_repo.display()
            ),
        )),
    }
}

pub(crate) fn preflight_locate_storage(
    storage: &StorageManager,
    canonical_repo: &Path,
    check_online_state_db: bool,
    create_temp_cache: bool,
) -> Result<(), (&'static str, String)> {
    let cache_db_wal = sqlite_sidecar_path(&storage.paths.cache_db_file, "-wal");
    let cache_db_shm = sqlite_sidecar_path(&storage.paths.cache_db_file, "-shm");
    for (label, path) in [
        ("cache_dir", storage.paths.cache_dir.as_path()),
        ("graphs_dir", storage.paths.graphs_dir.as_path()),
        ("cache_db_file", storage.paths.cache_db_file.as_path()),
        ("cache_db_wal", cache_db_wal.as_path()),
        ("cache_db_shm", cache_db_shm.as_path()),
    ] {
        check_path_outside_workspace(label, path, canonical_repo, "in-repository ")?;
    }
    if check_online_state_db {
        let state_db_wal = sqlite_sidecar_path(&storage.paths.state_db_file, "-wal");
        let state_db_shm = sqlite_sidecar_path(&storage.paths.state_db_file, "-shm");
        for (label, path) in [
            ("data_dir", storage.paths.data_dir.as_path()),
            ("state_db_file", storage.paths.state_db_file.as_path()),
            ("state_db_wal", state_db_wal.as_path()),
            ("state_db_shm", state_db_shm.as_path()),
        ] {
            check_path_outside_workspace(label, path, canonical_repo, "write-capable online ")?;
        }
    }
    let priv_temp = owner_private_temp_cache_dir();
    let resolves_to_priv_temp = storage.paths.cache_dir == priv_temp
        || match (
            resolve_path_fail_closed(&storage.paths.cache_dir),
            resolve_path_fail_closed(&priv_temp),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
    if resolves_to_priv_temp {
        ensure_private_temp_cache_dir_secure(&storage.paths.cache_dir, create_temp_cache)?;
    }
    Ok(())
}

pub(crate) fn classify_unusable_session(sess: &Stage0Session) -> Option<(&'static str, String)> {
    match &sess.state {
        GraphFreshnessState::UsableFresh { .. }
        | GraphFreshnessState::UsableWithDirtyOverlay { .. } => None,
        GraphFreshnessState::Incompatible(
            IncompatibleReason::MalformedManifest(m)
            | IncompatibleReason::SnapshotValidationFailed(m),
        ) => Some((
            "CORRUPT_GRAPH_ARTIFACT",
            format!("Graph artifact failed integrity/manifest validation: {m}"),
        )),
        GraphFreshnessState::FreshnessUnavailable(
            UnavailableReason::WorktreeScanFailed(m)
            | UnavailableReason::WorktreeIdFailed(m)
            | UnavailableReason::GitHeadLookupFailed(m)
            | UnavailableReason::GitStatusFailed(m),
        ) => Some((
            "GRAPH_RESOURCE_OR_SCAN_ERROR",
            format!("Worktree boundary or filesystem scan failed closed: {m}"),
        )),
        GraphFreshnessState::FreshnessUnavailable(
            UnavailableReason::ObservationBudgetExceeded {
                resource,
                actual,
                limit,
            },
        ) => Some((
            "GRAPH_RESOURCE_OR_SCAN_ERROR",
            format!("Worktree observation budget '{resource}' exceeded ({actual} > {limit})"),
        )),
        GraphFreshnessState::Unsupported(r) => Some((
            "GRAPH_UNAVAILABLE",
            format!("Graph unsupported for repository: {r:?}"),
        )),
        other => Some((
            "GRAPH_UNAVAILABLE",
            format!("Graph view not fresh or missing ({:?})", other.kind()),
        )),
    }
}

pub(crate) fn session_allows_on_demand_build(sess: &Stage0Session) -> bool {
    matches!(
        &sess.state,
        GraphFreshnessState::Missing(_)
            | GraphFreshnessState::Stale(_)
            | GraphFreshnessState::Incompatible(
                IncompatibleReason::ManifestSchemaMismatch { .. }
                    | IncompatibleReason::FormatOrAbiMismatch { .. }
                    | IncompatibleReason::BuilderSemanticsMismatch { .. }
            )
            | GraphFreshnessState::FreshnessUnavailable(
                UnavailableReason::SnapshotGcRaceExhausted(_)
                    | UnavailableReason::ConcurrentWorktreeChange(_)
                    | UnavailableReason::OverlayBuildFailed(_)
            )
    )
}

pub(crate) fn session_is_usable(sess: &Stage0Session) -> bool {
    matches!(
        sess.state,
        GraphFreshnessState::UsableFresh { .. } | GraphFreshnessState::UsableWithDirtyOverlay { .. }
    )
}

fn build_delivery_refs(
    advisories: &[priornoesis_locate::ValidatedMemoryAdvisory],
) -> Vec<DeliveredShardRef> {
    advisories
        .iter()
        .filter(|adv| {
            !matches!(
                adv.validation.influence_state,
                priornoesis_locate::MemoryInfluenceState::SuppressedStaleDecay
                    | priornoesis_locate::MemoryInfluenceState::UnavailableUnverified
            ) && (adv.anchors.is_empty()
                || adv.validation.anchor_state != priornoesis_symbol::AnchorState::TargetRemoved)
                && adv.validation.applicability != priornoesis_memory::ShardApplicability::NotApplicable
        })
        .map(|adv| {
            let partner_ids: Vec<String> = adv
                .conflict_partners
                .iter()
                .map(|p| p.partner_id.clone())
                .collect();
            let anchors: Vec<DeliveryAnchorIdentity> = adv
                .anchors
                .iter()
                .map(|a| DeliveryAnchorIdentity {
                    file_path: a.file_path.clone(),
                    symbol_name: a.symbol_name.clone().unwrap_or_default(),
                    canonical_key: a.canonical_key.clone().unwrap_or_default(),
                })
                .collect();
            let effective_trust = if adv.validation.binding_authority_granted {
                adv.trust_raw.as_str()
            } else {
                "TENTATIVE"
            };
            let malformed_metadata = adv
                .validation
                .reason_codes
                .contains(&priornoesis_locate::MemoryReasonCode::MalformedOrUnverifiedMetadata);
            let sig = compute_delivery_identity_v1(&DeliveryIdentityInput {
                shard_id: &adv.shard_id,
                store_key: &adv.store_key,
                kind: &adv.kind_raw,
                scope: &adv.scope_raw,
                statement: &adv.statement,
                stored_trust: &adv.trust_raw,
                effective_trust,
                evidence_raw: &adv.evidence_raw,
                technical_evidence: adv.validation.technical_evidence,
                human_authority: adv.validation.human_authority,
                malformed_metadata,
                anchor_state: if anchors.is_empty() {
                    None
                } else {
                    Some(adv.validation.anchor_state)
                },
                applicability: adv.validation.applicability.as_str(),
                conflict: !partner_ids.is_empty(),
                conflict_partners: &partner_ids,
                anchors: &anchors,
            });
            DeliveredShardRef {
                id: adv.shard_id.clone(),
                store_key: adv.store_key.clone(),
                state_sig: sig,
                conflict_partners: partner_ids,
            }
        })
        .collect()
}

fn bind_locate_delivery_target(
    storage: &StorageManager,
    repo_root: &Path,
    refs: &[DeliveredShardRef],
    session_id: Option<&str>,
    platform: Option<&str>,
    explicit_epoch: Option<i64>,
) -> Option<BoundDeliveryTarget> {
    if refs.is_empty() {
        return None;
    }
    let sid = session_id.map(str::trim).filter(|s| !s.is_empty())?;
    bind_delivery_target_before_emission(storage, repo_root, Some(sid), platform, explicit_epoch)
}

#[cfg(feature = "online")]
#[allow(clippy::too_many_arguments)]
fn execute_judge_for_locate<'s>(
    session: &'s Stage0Session,
    ranked: priornoesis_locate::VerifiedRanked<'s>,
    storage: &StorageManager,
    rt: &LocateRuntimeOpts,
    no_jev: bool,
    deep_limit: usize,
) -> Result<priornoesis_locate::VerifiedJudged<'s>, priornoesis_locate::JudgeError> {
    if rt.offline || no_jev {
        return judge_verified(session, ranked, None, &JudgmentPolicy::DisabledOffline);
    }
    let timeout_ms = (rt.timeout_secs.clamp(0.1, 8.0) * 1000.0).round() as u64;
    let budget_limits =
        priornoesis_client::BudgetLimits::load_from_env_and_config(&storage.paths.config_dir)
            .ok()
            .flatten();
    let cfg = priornoesis_client::ClientConfig {
        key_file: rt.key_file.clone(),
        provider: rt.provider.clone().or_else(|| Some("openrouter".to_string())),
        base_url: rt.base_url.clone(),
        timeout: Duration::from_millis(timeout_ms),
        max_retries: 2,
        offline: rt.offline,
        caller: "locate".to_string(),
        record_telemetry: false,
        budget_limits,
        task_session_key: "locate".to_string(),
        use_cache: true,
        validation_mode: priornoesis_judgment::ValidationMode::Strict,
        estimated_request_nano_usd: priornoesis_client::DEFAULT_LOCATE_ESTIMATED_REQUEST_NANO_USD,
    };
    // P7: the authoritative resolved effective machine policy (honors PRIORNOESIS_POLICY_FILE /
    // JEV_POLICY_FILE), shared by the client and the Locate adapter — never reconstructed here.
    let policy_file = priornoesis_core::paths::ResolvedPaths::resolve(None).policy_file;
    let validator = session.live_identity_validator().ok();
    let client_res = priornoesis_client::JevClient::new_lazy(cfg, storage.clone()).and_then(|c| {
        let mut built = c
            .with_policy_file(policy_file.clone())
            .with_strict_locate_budget_db(true)
            .with_require_repo_identity(true)
            .with_aggregate_deadline_ms(priornoesis_client::DEFAULT_LOCATE_AGGREGATE_DEADLINE_MS)?;
        if let Some(val) = validator {
            built = built.with_pre_attempt_hook(std::sync::Arc::new(move |_attempt| {
                val.revalidate().map_err(|reason| {
                    priornoesis_judgment::JudgmentError::PolicyBlocked(format!(
                        "Stage0Session drift detected: {reason}"
                    ))
                })
            }));
        }
        Ok(built)
    });
    let jcfg = JudgmentConfig {
        max_judge_candidates: deep_limit.min(HARD_MAX_JUDGE_CANDIDATES),
        ..JudgmentConfig::default()
    };
    let jpol = JudgmentPolicy::ExplicitAuthorized(jcfg);
    match client_res {
        Ok(client) => {
            if let Ok(adapter) =
                ProductionLocateJevAdapter::new(session, &client, Some(policy_file), rt.offline)
            {
                judge_verified(session, ranked, Some(&adapter), &jpol)
            } else {
                judge_verified(session, ranked, None, &jpol)
            }
        }
        Err(_) => judge_verified(session, ranked, None, &jpol),
    }
}

#[cfg(not(feature = "online"))]
#[allow(clippy::too_many_arguments)]
fn execute_judge_for_locate<'s>(
    session: &'s Stage0Session,
    ranked: priornoesis_locate::VerifiedRanked<'s>,
    _storage: &StorageManager,
    _rt: &LocateRuntimeOpts,
    _no_jev: bool,
    _deep_limit: usize,
) -> Result<priornoesis_locate::VerifiedJudged<'s>, priornoesis_locate::JudgeError> {
    judge_verified(session, ranked, None, &JudgmentPolicy::DisabledOffline)
}

fn cmd_locate(args: LocateArgs, rt: LocateRuntimeOpts) -> ExitCode {
    let json_mode = args.json;
    let goal = match validate_locate_flags(&args) {
        Ok(g) => g,
        Err((code, msg)) => return emit_cli_error(json_mode, code, &msg, ExitCode::BadRequest),
    };
    let canonical_repo = match std::fs::canonicalize(&args.repo) {
        Ok(p) if p.is_dir() => p,
        Ok(p) => {
            return emit_cli_error(
                json_mode,
                "BAD_REQUEST",
                &format!("--repo is not a directory: {}", p.display()),
                ExitCode::BadRequest,
            )
        }
        Err(e) => {
            return emit_cli_error(
                json_mode,
                "BAD_REQUEST",
                &format!("Invalid --repo '{}': {e}", args.repo.display()),
                ExitCode::BadRequest,
            )
        }
    };

    let storage = StorageManager::new(Some(&canonical_repo));
    let online_write_capable = cfg!(feature = "online") && !rt.offline && !args.no_jev;
    if let Err((code, msg)) =
        preflight_locate_storage(&storage, &canonical_repo, online_write_capable, true)
    {
        return emit_cli_error(json_mode, code, &msg, ExitCode::BadRequest);
    }

    let mut sess = evaluate_freshness_and_open(
        &canonical_repo,
        &storage.paths.graphs_dir,
        &FreshnessPolicy::default(),
    );
    if !session_is_usable(&sess) {
        if !session_allows_on_demand_build(&sess) {
            if let Some((code, msg)) = classify_unusable_session(&sess) {
                return emit_cli_error(json_mode, code, &msg, ExitCode::BadRequest);
            }
        }
        if args.no_build {
            return emit_cli_error(
                json_mode,
                "GRAPH_UNAVAILABLE",
                &format!(
                    "Graph view not fresh or missing ({:?}) and --no-build was specified.",
                    sess.state.kind()
                ),
                ExitCode::BadRequest,
            );
        }
        // L6-DEC-02: Default `priornoesis locate` builds/refreshes local graph on demand inside authorized
        // external cache_dir (orthogonal to `--offline` and `--no-jev`).
        if let Err(e) = GraphPublisher::publish_worktree(
            &canonical_repo,
            &storage.paths.graphs_dir,
            &PublishOptions::default(),
        ) {
            let err_code = match &e {
                PublishError::Scan(_) => "GRAPH_RESOURCE_OR_SCAN_ERROR",
                _ => "GRAPH_BUILD_FAILED",
            };
            return emit_cli_error(
                json_mode,
                err_code,
                &format!("Graph build failed: {e}"),
                ExitCode::BadRequest,
            );
        }
        sess = evaluate_freshness_and_open(
            &canonical_repo,
            &storage.paths.graphs_dir,
            &FreshnessPolicy::default(),
        );
    }
    if let Some((code, msg)) = classify_unusable_session(&sess) {
        return emit_cli_error(json_mode, code, &msg, ExitCode::BadRequest);
    }

    let budgets = HarvestBudgets {
        wide_limit: args.wide_limit,
        ..HarvestBudgets::default()
    };
    let harvest_req = HarvestRequest {
        query: goal.clone(),
        search_terms: args.terms.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        scope_prefix: args.scope.clone(),
        budgets,
        ..HarvestRequest::default()
    };

    let harvested = match harvest_verified_from_session(&sess, &harvest_req, &HarvestL3Policy::default()) {
        Ok(h) => h,
        Err(e) => {
            return emit_cli_error(
                json_mode,
                "HARVEST_FAILED",
                &format!("Harvest failed: {e}"),
                ExitCode::BadRequest,
            )
        }
    };

    let ranked = match rank_verified(&sess, harvested, &RankPolicy::verified_default()) {
        Ok(r) => r,
        Err(e) => {
            return emit_cli_error(
                json_mode,
                "RANK_FAILED",
                &format!("Rank failed: {e}"),
                ExitCode::BadRequest,
            )
        }
    };

    let judged = match execute_judge_for_locate(
        &sess,
        ranked,
        &storage,
        &rt,
        args.no_jev,
        args.deep_limit,
    ) {
        Ok(j) => j,
        Err(e) => {
            return emit_cli_error(
                json_mode,
                "JUDGE_FAILED",
                &format!("Judgment failed: {e}"),
                ExitCode::BadRequest,
            )
        }
    };

    let exec_metrics = judged.execution_metrics().cloned();

    // Honest CLI parameter mapping (`04b` §1): preserve Stage-2 C2 adaptive shortlist with NO 0.32 cutoff!
    let sl_policy = ShortlistPolicy {
        min_shortlist: args.top.min(args.deep_limit),
        max_shortlist: args.deep_limit,
        ..ShortlistPolicy::default()
    };
    let verified_sl = match build_shortlist_verified_sealed(&sess, judged, &sl_policy) {
        Ok(s) => s,
        Err(e) => {
            return emit_cli_error(
                json_mode,
                "SHORTLIST_FAILED",
                &format!("Shortlist failed: {e}"),
                ExitCode::BadRequest,
            )
        }
    };

    let sl_files: Vec<String> = verified_sl
        .result()
        .shortlist
        .iter()
        .map(|c| c.rel_path.clone())
        .collect();
    let effective_memory = !args.no_memory;
    let store_ctx = resolve_store_context(&canonical_repo);
    let store_key = store_ctx.store_key;
    let mut l4_pol = L4Policy::l5_production_wal();
    if !effective_memory {
        l4_pol.memory.include_preferences = false;
    }
    let l4_req = L4Request {
        store_key: store_key.clone(),
        memory_db_path: if effective_memory {
            Some(storage.paths.state_db_file.clone())
        } else {
            None
        },
        memory_candidate_files: if effective_memory {
            sl_files
        } else {
            Vec::new()
        },
        ..Default::default()
    };
    let l4_res = match analyze_l4_verified(&sess, &verified_sl, &l4_req, &l4_pol) {
        Ok(r) => r,
        Err(e) => {
            return emit_cli_error(
                json_mode,
                "L4_ANALYZE_FAILED",
                &format!("L4 analysis failed: {e}"),
                ExitCode::BadRequest,
            )
        }
    };

    let created_at = now_unix_secs();
    let expires_at = created_at + LOCATE_ARTIFACT_TTL_SECS;
    let applicability = sess.source_applicability_snapshot();
    let delivery_refs = if effective_memory {
        build_delivery_refs(&l4_res.memory.advisories)
    } else {
        Vec::new()
    };

    let options_binding = LocateResultOptionsBinding {
        goal: goal.clone(),
        terms: args.terms.clone(),
        scope: args.scope.clone(),
        top: args.top,
        wide_limit: args.wide_limit,
        deep_limit: args.deep_limit,
        threshold: args.threshold,
        detail: args.detail.as_str().to_string(),
        no_jev: args.no_jev || rt.offline,
        include_memory: effective_memory,
    };

    let memory_freshness = json!({
        "binding_version": 2,
        "memory_enabled": effective_memory,
        "store_key": store_key,
        "observed_revision": l4_res.memory.diagnostics.observed_memory_revision,
        "state_fingerprint": l4_res.memory.diagnostics.observed_memory_state_fingerprint,
        "memory_status": l4_res.memory.diagnostics.status,
        "advisory_count": l4_res.memory.advisories.len(),
        "bounded_or_partial": l4_res.memory.diagnostics.load_diagnostics.truncated_by_budget_or_malformed
            || l4_res.memory.diagnostics.truncated_by_dto_budget
            || l4_res.memory.diagnostics.anchor_source_budget_rejections > 0,
    });

    let artifact_payload = json!({
        "schema_version": priornoesis_locate::LOCATE_RESULT_SCHEMA_VERSION,
        "options": options_binding,
        "applicability": applicability,
        "shortlist": l4_res.shortlist,
        "execution_metrics": exec_metrics,
        "impact": l4_res.impact,
        "memory": l4_res.memory,
        "memory_freshness": memory_freshness,
        "accounting": l4_res.accounting,
        "delivery_refs": delivery_refs,
        "created_at": created_at,
        "expires_at": expires_at,
    });

    let payload_json = match serde_json::to_string(&artifact_payload) {
        Ok(s) => s,
        Err(e) => {
            return emit_cli_error(
                json_mode,
                "SERIALIZE_FAILED",
                &format!("Failed serializing locate payload: {e}"),
                ExitCode::BadRequest,
            )
        }
    };
    if payload_json.len() > MAX_LOCATE_ARTIFACT_BYTES {
        return emit_cli_error(
            json_mode,
            "PAYLOAD_TOO_LARGE",
            &format!(
                "Serialized artifact ({} bytes) exceeds 2 MiB ceiling ({MAX_LOCATE_ARTIFACT_BYTES})",
                payload_json.len()
            ),
            ExitCode::BadRequest,
        );
    }

    let payload_blake3 = compute_locate_payload_blake3(&payload_json);
    let result_id = compute_locate_result_id(&LocateResultIdentityInputs {
        options: options_binding,
        applicability: applicability.clone(),
        schema_version: priornoesis_locate::LOCATE_RESULT_SCHEMA_VERSION,
        created_at,
        expires_at,
        actual_persisted_payload_blake3: payload_blake3.clone(),
    });

    let mut cache_persisted = false;
    if !args.no_cache_result {
        let rec = LocateArtifactRecord {
            result_id: result_id.clone(),
            repo_root: canonical_repo.to_string_lossy().into_owned(),
            payload_json,
            created_at,
            expires_at,
            schema_version: priornoesis_locate::LOCATE_RESULT_SCHEMA_VERSION as i64,
            worktree_root: applicability.worktree_root.clone(),
            branch: applicability.branch.clone(),
            head_commit: applicability.head_commit.clone(),
            dirty_files_digest: applicability.dirty_files_digest.clone(),
            captured_files_digest: applicability.captured_files_digest.clone(),
            view_generation_id: applicability.view_generation_id.clone(),
            payload_blake3,
        };
        if let Ok(mut cdb) = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL) {
            if cdb.store_locate_artifact(&rec, created_at).is_ok() {
                cache_persisted = true;
            }
        }
    }

    let mut warnings: Vec<String> = Vec::new();
    if l4_res.shortlist.judgment.fallback_used {
        warnings.push(format!(
            "JUDGMENT_FALLBACK: {:?}; preserved deterministic Stage-2 shortlist without JEV scores",
            l4_res.shortlist.judgment.status
        ));
    }
    if !cache_persisted && !args.no_cache_result {
        warnings.push("CACHE_DEGRADED: failed persisting artifact to cache.sqlite".to_string());
    }
    if effective_memory && l4_res.memory.advisories.is_empty() {
        warnings.extend(l4_res.memory.diagnostics.notes.iter().cloned());
    }

    let impact_summary = json!({
        "seeds": l4_res.impact.seeds.len(),
        "incoming_count": l4_res.impact.incoming_relations.len(),
        "outgoing_count": l4_res.impact.outgoing_relations.len(),
        "linked_tests_count": l4_res.impact.linked_tests.len(),
        "seed_communities_count": l4_res.impact.seed_communities.len(),
        "community_peers_count": l4_res.impact.community_peers.len(),
        "rationale_provenance_count": l4_res.impact.rationale_provenance.len(),
        "peer_status": l4_res.impact.peer_status,
    });

    let rendered = if args.detail == LocateDetail::Brief {
        let proj = build_brief_projection(
            &args.repo,
            &result_id,
            cache_persisted,
            expires_at,
            sess.state.kind(),
            effective_memory,
            &warnings,
            &l4_res,
        );
        if args.json {
            format!(
                "{}\n",
                serde_json::to_string_pretty(&proj.to_json_value()).unwrap_or_default()
            )
        } else {
            render_brief_text(&proj)
        }
    } else if args.json {
        let impact_val = match args.detail {
            LocateDetail::Compact => impact_summary.clone(),
            LocateDetail::Impact | LocateDetail::Full => json!(l4_res.impact),
            LocateDetail::Brief => unreachable!(),
        };
        let out_obj = json!({
            "ok": true,
            "result_id": result_id,
            "short_id": &result_id[..12.min(result_id.len())],
            "schema_version": priornoesis_locate::LOCATE_RESULT_SCHEMA_VERSION,
            "cache_persisted": cache_persisted,
            "threshold_recorded": args.threshold,
            "detail": args.detail.as_str(),
            "shortlist": l4_res.shortlist,
            "memory": l4_res.memory,
            "impact_summary": impact_summary,
            "impact": impact_val,
            "execution_metrics": exec_metrics,
            "accounting": l4_res.accounting,
            "warnings": warnings,
            "applicability": applicability,
            "created_at": created_at,
            "expires_at": expires_at,
        });
        format!("{}\n", serde_json::to_string_pretty(&out_obj).unwrap_or_default())
    } else {
        let mut lines = Vec::new();
        lines.push(format!(
            "LOCATE_OK | id={result_id} | cached={cache_persisted} | detail={} | candidates={} | advisories={}",
            args.detail.as_str(),
            l4_res.shortlist.shortlist.len(),
            l4_res.memory.advisories.len()
        ));
        for w in &warnings {
            lines.push(format!("  warning: {w}"));
        }
        for (i, c) in l4_res.shortlist.shortlist.iter().enumerate() {
            lines.push(format!("  [{i}] {} ({:?})", c.rel_path, c.tier));
        }
        lines.push(format!(
            "  impact_summary: seeds={} callers={} deps={} tests={} peers={}",
            l4_res.impact.seeds.len(),
            l4_res.impact.incoming_relations.len(),
            l4_res.impact.outgoing_relations.len(),
            l4_res.impact.linked_tests.len(),
            l4_res.impact.community_peers.len(),
        ));
        if effective_memory && !l4_res.memory.advisories.is_empty() {
            lines.push(format!("  memory_advisories ({}):", l4_res.memory.advisories.len()));
            for adv in &l4_res.memory.advisories {
                let is_malformed = adv
                    .validation
                    .reason_codes
                    .contains(&priornoesis_locate::MemoryReasonCode::MalformedOrUnverifiedMetadata);
                let qual = if adv.trust_raw != "TENTATIVE" || is_malformed {
                    format!(
                        "|effective=TENTATIVE|{:?}|non_binding",
                        adv.validation.technical_evidence
                    )
                } else {
                    String::new()
                };
                let curr_qual = if adv.validation.anchor_state != priornoesis_symbol::AnchorState::AnchorUnchanged
                    || adv.validation.applicability != priornoesis_memory::ShardApplicability::Applicable
                {
                    format!(
                        "|state={:?}|applicability={}",
                        adv.validation.anchor_state,
                        adv.validation.applicability.as_str()
                    )
                } else {
                    String::new()
                };
                lines.push(format!(
                    "    memory[{}|{}{qual}{curr_qual}]: {}",
                    adv.shard_id, adv.trust_raw, adv.statement
                ));
            }
        }
        if matches!(args.detail, LocateDetail::Impact | LocateDetail::Full) {
            lines.push(format!(
                "  impact: outgoing={} incoming={} linked_tests={} seed_communities={} peers={} rationale={}",
                l4_res.impact.outgoing_relations.len(),
                l4_res.impact.incoming_relations.len(),
                l4_res.impact.linked_tests.len(),
                l4_res.impact.seed_communities.len(),
                l4_res.impact.community_peers.len(),
                l4_res.impact.rationale_provenance.len(),
            ));
            for sc in l4_res.impact.seed_communities.iter().take(16) {
                lines.push(format!(
                    "    seed_community: {} (cid={}, name={}, {:?})",
                    sc.rel_path,
                    sc.community_id,
                    sc.community_name.as_deref().unwrap_or("<unnamed>"),
                    sc.provenance,
                ));
            }
            for rel in l4_res.impact.incoming_relations.iter().take(16) {
                lines.push(format!("    caller: {} -> {} ({:?})", rel.peer_rel_path, rel.peer_name, rel.relation));
            }
            for rel in l4_res.impact.outgoing_relations.iter().take(16) {
                lines.push(format!("    dep: {} ({:?})", rel.peer_rel_path, rel.relation));
            }
            for lt in l4_res.impact.linked_tests.iter().take(16) {
                lines.push(format!("    test: {} ({:?})", lt.rel_path, lt.evidence_kind));
            }
            for peer in l4_res.impact.community_peers.iter().take(16) {
                lines.push(format!("    peer: {} (cid={}, {:?})", peer.rel_path, peer.community_id, peer.provenance));
            }
            for rp in l4_res.impact.rationale_provenance.iter().take(16) {
                lines.push(format!("    rationale[{}|current={}]: {}", rp.canonical_key, rp.is_current, rp.rationale_text));
            }
        }
        if args.detail == LocateDetail::Full {
            lines.push(format!(
                "  accounting: shortlist_bytes={} impact_bytes={} memory_bytes={} total_bytes={} max_bytes={}",
                l4_res.accounting.shortlist_logical_bytes,
                l4_res.accounting.impact_logical_bytes,
                l4_res.accounting.memory_logical_bytes,
                l4_res.accounting.total_l4_dto_bytes,
                l4_res.accounting.max_total_l4_dto_bytes,
            ));
            if let Some(ref em) = exec_metrics {
                lines.push(format!(
                    "  execution_metrics: logical_calls={} http_attempts={} cost_nano_usd={}",
                    em.logical_backend_calls, em.http_attempts_executed, em.cumulative_cost_nano_usd,
                ));
            }
        }
        format!("{}\n", lines.join("\n"))
    };

    let bound_target = if effective_memory {
        bind_locate_delivery_target(
            &storage,
            &canonical_repo,
            &delivery_refs,
            args.delivery_session.as_deref(),
            args.delivery_platform.as_deref(),
            args.delivery_epoch,
        )
    } else {
        None
    };

    // MEMORY-06A-R2: a write+flush to the OS null device is not a qualifying Memory emission.
    let receipts_qualify = priornoesis_storage::output_sink::classify_stdout().qualifies_memory_emission();
    let stdout = std::io::stdout();
    let mut writer = BufWriter::new(stdout.lock());
    write_flush_and_maybe_commit(&mut writer, rendered.as_bytes(), || {
        if let Some(target) = bound_target.as_ref().filter(|_| receipts_qualify) {
            commit_bound_delivery_receipts(
                &storage,
                &canonical_repo,
                &delivery_refs,
                target,
                "locate",
            );
        }
    })
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn live_applicability_snapshot_fallback(repo: &Path) -> SourceApplicabilitySnapshot {
    let root_str = std::fs::canonicalize(repo)
        .unwrap_or_else(|_| repo.to_path_buf())
        .to_string_lossy()
        .into_owned();
    let (branch, head_commit) = if find_nearest_git_root(repo).is_some() {
        let snap = git_snapshot(repo, false);
        let oid = read_git_head_oid_bytes(repo).ok().and_then(|res| match res {
            GitHeadOidResult::Sha1(b) => Some(bytes_to_hex(&b)),
            GitHeadOidResult::Sha256(b) => Some(bytes_to_hex(&b)),
            _ => None,
        });
        (Some(snap.branch), oid)
    } else {
        (None, None)
    };
    SourceApplicabilitySnapshot {
        worktree_root: root_str,
        worktree_id: String::new(),
        branch,
        head_commit,
        dirty_files_digest: String::new(),
        captured_files_digest: String::new(),
        view_generation_id: String::new(),
        payload_blake3: String::new(),
        lang_mask: priornoesis_graph::scanner::enabled_implemented_langs_mask() as u64,
    }
}

fn render_expand_section(payload: &Value, section: ExpandSection) -> Value {
    match section {
        ExpandSection::Impact => payload.get("impact").cloned().unwrap_or(Value::Null),
        ExpandSection::Callers => payload
            .pointer("/impact/incoming_relations")
            .cloned()
            .unwrap_or_else(|| json!([])),
        ExpandSection::Deps => payload
            .pointer("/impact/outgoing_relations")
            .cloned()
            .unwrap_or_else(|| json!([])),
        ExpandSection::Tests => {
            if let Some(lt) = payload.pointer("/impact/linked_tests") {
                if !lt.is_null() {
                    return json!({
                        "status": "OK",
                        "legacy_l5_artifact_missing_l6_field": false,
                        "linked_tests": lt,
                        "test_candidates": lt,
                    });
                }
            }
            json!({
                "status": "LEGACY_FIELD_ABSENT",
                "legacy_l5_artifact_missing_l6_field": true,
                "missing_field": "impact.linked_tests",
                "linked_tests": Value::Null,
            })
        }
        ExpandSection::Peers => {
            if let Some(cp) = payload.pointer("/impact/community_peers") {
                if !cp.is_null() {
                    let peer_status = payload.pointer("/impact/peer_status").cloned().unwrap_or(Value::Null);
                    let inspected = payload
                        .pointer("/impact/peer_file_records_inspected")
                        .cloned()
                        .unwrap_or(Value::Null);
                    let seed_communities = payload
                        .pointer("/impact/seed_communities")
                        .cloned()
                        .unwrap_or_else(|| json!([]));
                    return json!({
                        "status": "OK",
                        "legacy_l5_artifact_missing_l6_field": false,
                        "peer_status": peer_status,
                        "peer_file_records_inspected": inspected,
                        "seed_communities": seed_communities,
                        "peers": cp,
                    });
                }
            }
            json!({
                "status": "LEGACY_FIELD_ABSENT",
                "legacy_l5_artifact_missing_l6_field": true,
                "missing_field": "impact.community_peers",
                "peers": Value::Null,
            })
        }
        ExpandSection::Memory => payload.get("memory").cloned().unwrap_or(Value::Null),
        ExpandSection::Full => payload.clone(),
    }
}

fn is_valid_nsfp_v1(s: &str) -> bool {
    s.strip_prefix(MEMORY_STATE_FINGERPRINT_PREFIX).is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// Verify cached Memory freshness (`binding_version == 2` with snapshot `nsfp-v1:` fingerprint) for `memory` and `full` expand projections.
/// Never emits stale advisory bodies, never mutates/creates `state.sqlite`, and is never overridden by `--allow-stale`.
fn verify_cached_memory_freshness(
    payload: &Value,
    storage: &StorageManager,
    canonical_repo: &Path,
) -> Result<(), (&'static str, String)> {
    let has_advisories = payload
        .pointer("/memory/advisories")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty());
    let has_delivery_refs = payload
        .get("delivery_refs")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty());

    let Some(mf_val) = payload.get("memory_freshness") else {
        let mem_disabled_explicit = payload
            .pointer("/options/include_memory")
            .and_then(Value::as_bool)
            == Some(false);
        if mem_disabled_explicit && !has_advisories && !has_delivery_refs {
            return Ok(());
        }
        return Err((
            "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE",
            "Cached artifact lacks Memory freshness binding; run a fresh `priornoesis locate` to query current Memory advisories."
                .to_string(),
        ));
    };

    let Some(mf_obj) = mf_val.as_object() else {
        return Err((
            "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE",
            "Malformed memory_freshness metadata on cached artifact; re-run `priornoesis locate`."
                .to_string(),
        ));
    };
    let binding_ver = mf_obj.get("binding_version").and_then(Value::as_u64);
    let Some(mem_enabled) = mf_obj.get("memory_enabled").and_then(Value::as_bool) else {
        return Err((
            "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE",
            "Malformed memory_freshness.memory_enabled field; re-run `priornoesis locate`.".to_string(),
        ));
    };
    if !mem_enabled {
        if has_advisories || has_delivery_refs {
            return Err((
                "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE",
                "Inconsistent memory_freshness metadata (memory_enabled=false with Memory advisories); re-run `priornoesis locate`."
                    .to_string(),
            ));
        }
        if matches!(binding_ver, Some(1 | 2)) {
            return Ok(());
        }
        return Err((
            "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE",
            "Unsupported memory_freshness binding_version on cached artifact; re-run `priornoesis locate`."
                .to_string(),
        ));
    }

    if binding_ver != Some(2) {
        return Err((
            "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE",
            "Cached artifact lacks MEMORY-05B generation/state fingerprint binding (`binding_version=2`); re-run `priornoesis locate`."
                .to_string(),
        ));
    }
    let Some(stored_store_key) = mf_obj
        .get("store_key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err((
            "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE",
            "Missing or empty memory_freshness.store_key; re-run `priornoesis locate`.".to_string(),
        ));
    };
    let Some(stored_rev_val) = mf_obj.get("observed_revision") else {
        return Err((
            "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE",
            "Missing memory_freshness.observed_revision; re-run `priornoesis locate`.".to_string(),
        ));
    };
    let stored_rev: MemoryRevisionObservation =
        serde_json::from_value(stored_rev_val.clone()).map_err(|_| {
            (
                "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE",
                "Malformed memory_freshness.observed_revision; re-run `priornoesis locate`.".to_string(),
            )
        })?;

    let stored_fp: Option<&str> = match mf_obj.get("state_fingerprint") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if is_valid_nsfp_v1(s) => Some(s.as_str()),
        Some(_) => {
            return Err((
                "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE",
                "Malformed memory_freshness.state_fingerprint; re-run `priornoesis locate`.".to_string(),
            ));
        }
    };

    let live_store_key = resolve_store_context(canonical_repo).store_key;
    if stored_store_key != live_store_key {
        return Err((
            "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE",
            "Cached artifact store_key does not match target repository namespace; re-run `priornoesis locate`."
                .to_string(),
        ));
    }

    match stored_rev {
        MemoryRevisionObservation::Unestablished
        | MemoryRevisionObservation::RevisionRowAbsent {
            namespace_has_shards: true,
        } => {
            return Err((
                "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE",
                "Memory freshness was unestablished when cached artifact was created; re-run `priornoesis locate`."
                    .to_string(),
            ));
        }
        MemoryRevisionObservation::StoreAbsent
        | MemoryRevisionObservation::RevisionRowAbsent {
            namespace_has_shards: false,
        } => {
            if has_advisories || has_delivery_refs || stored_fp.is_some() {
                return Err((
                    "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE",
                    "Inconsistent memory_freshness binding (empty store observation with advisories or state_fingerprint); re-run `priornoesis locate`."
                        .to_string(),
                ));
            }
        }
        MemoryRevisionObservation::Present { .. } => {
            if stored_fp.is_none() {
                return Err((
                    "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE",
                    "Missing memory_freshness.state_fingerprint for present namespace revision; re-run `priornoesis locate`."
                        .to_string(),
                ));
            }
        }
    }

    let mem_pol = MemoryPolicy::l5_production_wal();
    let live_read = observe_memory_freshness_readonly(
        &storage.paths.state_db_file,
        &live_store_key,
        LockWaitBudget::RecallMs(mem_pol.sqlite_readonly_busy_timeout_ms),
        mem_pol.sqlite_query_work_timeout_ms,
    );
    let live_obs = match live_read {
        MemoryFreshnessReadResult::Observed(obs) => obs,
        MemoryFreshnessReadResult::Unavailable { reason, detail } => {
            return Err((
                "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE",
                format!(
                    "Read-only Memory freshness check unavailable ({reason:?}: {detail}); cannot serve cached Memory advisories."
                ),
            ));
        }
        MemoryFreshnessReadResult::Error(msg) => {
            return Err((
                "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE",
                format!(
                    "Read-only Memory freshness check failed ({msg}); cannot serve cached Memory advisories."
                ),
            ));
        }
    };

    match (stored_rev, stored_fp, live_obs.revision, live_obs.state_fingerprint.as_deref()) {
        (
            MemoryRevisionObservation::Present { revision: s },
            Some(sfp),
            MemoryRevisionObservation::Present { revision: l },
            Some(lfp),
        ) if s == l && sfp == lfp => Ok(()),
        (
            MemoryRevisionObservation::Present { revision: s },
            Some(_),
            MemoryRevisionObservation::Present { revision: l },
            Some(_),
        ) if s != l => Err((
            "MEMORY_ARTIFACT_STALE",
            format!(
                "Cached Memory revision ({s}) no longer matches live namespace revision ({l}); run a fresh `priornoesis locate`."
            ),
        )),
        (
            MemoryRevisionObservation::Present { revision: s },
            Some(_),
            MemoryRevisionObservation::Present { revision: _ },
            Some(_),
        ) => Err((
            "MEMORY_ARTIFACT_STALE",
            format!(
                "Cached Memory snapshot fingerprint no longer matches live namespace state at revision ({s}); run a fresh `priornoesis locate`."
            ),
        )),
        (
            MemoryRevisionObservation::Present { .. },
            Some(_),
            MemoryRevisionObservation::Present { .. },
            None,
        ) => Err((
            "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE",
            "Live namespace state fingerprint unavailable (bound exceeded or malformed storage); cannot verify cached Memory freshness."
                .to_string(),
        )),
        (
            MemoryRevisionObservation::Present { revision: s },
            Some(_),
            MemoryRevisionObservation::StoreAbsent
            | MemoryRevisionObservation::RevisionRowAbsent { .. },
            _,
        ) => Err((
            "MEMORY_ARTIFACT_STALE",
            format!(
                "Cached Memory revision ({s}) no longer exists in live Memory store; run a fresh `priornoesis locate`."
            ),
        )),
        (
            MemoryRevisionObservation::StoreAbsent
            | MemoryRevisionObservation::RevisionRowAbsent {
                namespace_has_shards: false,
            },
            None,
            MemoryRevisionObservation::StoreAbsent
            | MemoryRevisionObservation::RevisionRowAbsent {
                namespace_has_shards: false,
            },
            _,
        ) => Ok(()),
        (
            MemoryRevisionObservation::StoreAbsent
            | MemoryRevisionObservation::RevisionRowAbsent {
                namespace_has_shards: false,
            },
            None,
            MemoryRevisionObservation::Present { revision: l },
            _,
        ) => Err((
            "MEMORY_ARTIFACT_STALE",
            format!(
                "Namespace Memory revision changed from uninitialized/empty to revision ({l}) since Locate; run a fresh `priornoesis locate`."
            ),
        )),
        (
            MemoryRevisionObservation::StoreAbsent
            | MemoryRevisionObservation::RevisionRowAbsent {
                namespace_has_shards: false,
            },
            None,
            MemoryRevisionObservation::RevisionRowAbsent {
                namespace_has_shards: true,
            },
            _,
        ) => Err((
            "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE",
            "Live namespace contains shards without a revision row; cannot establish cached Memory freshness."
                .to_string(),
        )),
        (_, _, MemoryRevisionObservation::Unestablished, _)
        | (MemoryRevisionObservation::Unestablished, _, _, _)
        | (
            MemoryRevisionObservation::RevisionRowAbsent {
                namespace_has_shards: true,
            },
            _,
            _,
            _,
        )
        | (_, _, _, _) => Err((
            "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE",
            "Memory revision state is malformed or unestablished; cannot serve cached Memory advisories."
                .to_string(),
        )),
    }
}

fn cmd_expand(args: ExpandArgs) -> ExitCode {
    let json_mode = args.json;
    let canonical_repo = match std::fs::canonicalize(&args.repo) {
        Ok(p) if p.is_dir() => p,
        Ok(p) => {
            return emit_cli_error(
                json_mode,
                "BAD_REQUEST",
                &format!("--repo is not a directory: {}", p.display()),
                ExitCode::BadRequest,
            )
        }
        Err(e) => {
            return emit_cli_error(
                json_mode,
                "BAD_REQUEST",
                &format!("Invalid --repo '{}': {e}", args.repo.display()),
                ExitCode::BadRequest,
            )
        }
    };

    let storage = StorageManager::new(Some(&canonical_repo));
    if let Err((code, msg)) = preflight_locate_storage(&storage, &canonical_repo, false, false) {
        return emit_cli_error(json_mode, code, &msg, ExitCode::BadRequest);
    }
    let mut cdb = match storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL) {
        Ok(c) => c,
        Err(e) => {
            return emit_cli_error(
                json_mode,
                "CACHE_UNAVAILABLE",
                &format!("Cannot open cache.sqlite for expand: {e}"),
                ExitCode::BadRequest,
            )
        }
    };

    let now_secs = now_unix_secs();
    let rec = match cdb.load_locate_artifact_bounded(&args.result_id, now_secs) {
        Ok(r) => r,
        Err(LocateArtifactError::CorruptArtifact(msg)) => {
            // CorruptArtifact is NEVER valid or servable even under `--allow-stale` (`L5-FINAL-05`)
            return emit_cli_error(json_mode, "CORRUPT_ARTIFACT", &msg, ExitCode::BadRequest);
        }
        Err(LocateArtifactError::AmbiguousResultPrefix { prefix, count }) => {
            return emit_cli_error(
                json_mode,
                "AMBIGUOUS_PREFIX",
                &format!("AmbiguousResultPrefix '{prefix}' matched {count} artifacts"),
                ExitCode::BadRequest,
            );
        }
        Err(LocateArtifactError::NotFound(id)) => {
            return emit_cli_error(
                json_mode,
                "NOT_FOUND",
                &format!("Locate artifact not found: {id}"),
                ExitCode::BadRequest,
            );
        }
        Err(e) => {
            return emit_cli_error(
                json_mode,
                "ARTIFACT_ERROR",
                &format!("Failed loading locate artifact: {e}"),
                ExitCode::BadRequest,
            );
        }
    };
    drop(cdb);

    let payload: Value = match serde_json::from_str(&rec.payload_json) {
        Ok(v) => v,
        Err(e) => {
            return emit_cli_error(
                json_mode,
                "CORRUPT_ARTIFACT",
                &format!("CorruptArtifact JSON: {e}"),
                ExitCode::BadRequest,
            )
        }
    };

    // L6-DEC-03 Precedence:
    // 1. CORRUPT_ARTIFACT (already rejected above, never overridable)
    // 2. RESULT_EXPIRED (`now_secs >= rec.expires_at` hard 24h TTL -> exit 12 ALWAYS, never overridable via `--allow-stale`)
    // 3. STALE_RESULT (repo/branch/head/graph drift within TTL -> exit 12 default; `--allow-stale` non-current with 0 receipts)
    if !rec.expires_at.is_finite() || now_secs >= rec.expires_at {
        return emit_cli_error(
            json_mode,
            "RESULT_EXPIRED",
            "RESULT_EXPIRED: cached locate artifact exceeded 24h TTL (not overridable with --allow-stale)",
            ExitCode::BadRequest,
        );
    }

    let live_sess = evaluate_freshness_and_open(
        &canonical_repo,
        &storage.paths.graphs_dir,
        &FreshnessPolicy::default(),
    );
    let live_snap = if session_is_usable(&live_sess) {
        live_sess.source_applicability_snapshot()
    } else {
        live_applicability_snapshot_fallback(&canonical_repo)
    };

    let stored_binding = StoredApplicabilityBinding {
        schema_version: rec.schema_version.max(0) as u32,
        worktree_root: rec.worktree_root.clone(),
        branch: rec.branch.clone(),
        head_commit: rec.head_commit.clone(),
        dirty_files_digest: rec.dirty_files_digest.clone(),
        captured_files_digest: rec.captured_files_digest.clone(),
        view_generation_id: rec.view_generation_id.clone(),
        payload_blake3: rec.payload_blake3.clone(),
        lang_mask: payload
            .pointer("/applicability/lang_mask")
            .and_then(Value::as_u64)
            .unwrap_or(0),
    };
    let mut live_cmp = live_snap.clone();
    // Note: SQLite stored `rec.payload_blake3` checks artifact integrity, whereas `applicability.payload_blake3`
    // checks graph CSR payload digest; compare stored graph payload_blake3 when present!
    let stored_graph_b3 = payload
        .pointer("/applicability/payload_blake3")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let stored_for_app = StoredApplicabilityBinding {
        payload_blake3: stored_graph_b3,
        ..stored_binding
    };
    if !session_is_usable(&live_sess) {
        live_cmp.payload_blake3.clear();
    }

    let drifted_fields = match check_locate_result_applicability(
        &stored_for_app,
        &live_cmp,
        rec.created_at,
        rec.expires_at,
        now_secs,
    ) {
        Ok(()) => Vec::new(),
        Err(fields) => fields,
    };

    // Check Memory revision freshness BEFORE `--allow-stale` for Memory-bearing sections
    // (`memory` and `full`); graph-only sections stay decoupled and do not read `state.sqlite`.
    if matches!(args.section, ExpandSection::Memory | ExpandSection::Full) {
        if let Err((code, msg)) =
            verify_cached_memory_freshness(&payload, &storage, &canonical_repo)
        {
            return emit_cli_error(json_mode, code, &msg, ExitCode::BadRequest);
        }
    }

    let is_current = drifted_fields.is_empty();
    if !is_current && !args.allow_stale {
        return emit_cli_error(
            json_mode,
            "STALE_RESULT",
            &format!(
                "STALE_RESULT: repository/graph/TTL drifted [{}]; re-run `priornoesis locate` or pass --allow-stale",
                drifted_fields.join(", ")
            ),
            ExitCode::BadRequest,
        );
    }

    let section_val = render_expand_section(&payload, args.section);
    let delivery_refs: Vec<DeliveredShardRef> = payload
        .get("delivery_refs")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    let rendered = if json_mode {
        let out = json!({
            "ok": true,
            "result_id": rec.result_id,
            "section": args.section.as_str(),
            "status": if is_current { "OK" } else { "STALE_RESULT" },
            "is_current": is_current,
            "drifted_fields": drifted_fields,
            "historical_warning": if is_current {
                Value::Null
            } else {
                Value::String("STALE_RESULT (historical non-current artifact; 0 current delivery receipts recorded)".into())
            },
            "data": section_val,
        });
        format!("{}\n", serde_json::to_string_pretty(&out).unwrap_or_default())
    } else {
        let warn_line = if is_current {
            String::new()
        } else {
            format!(
                "WARNING: STALE_RESULT (historical non-current; drifted=[{}])\n",
                drifted_fields.join(",")
            )
        };
        format!(
            "{warn_line}EXPAND_OK | id={} | section={} | is_current={is_current}\n{}\n",
            rec.result_id,
            args.section.as_str(),
            serde_json::to_string_pretty(&section_val).unwrap_or_default()
        )
    };

    let bound_target = if is_current
        && matches!(args.section, ExpandSection::Memory | ExpandSection::Full)
    {
        bind_locate_delivery_target(
            &storage,
            &canonical_repo,
            &delivery_refs,
            args.delivery_session.as_deref(),
            args.delivery_platform.as_deref(),
            args.delivery_epoch,
        )
    } else {
        None
    };

    // MEMORY-06A-R2: a write+flush to the OS null device is not a qualifying Memory emission.
    let receipts_qualify = priornoesis_storage::output_sink::classify_stdout().qualifies_memory_emission();
    let stdout = std::io::stdout();
    let mut writer = BufWriter::new(stdout.lock());
    write_flush_and_maybe_commit(&mut writer, rendered.as_bytes(), || {
        // Delivery receipts commit ONLY when current (`!allow_stale` non-current) and `memory|full` requested
        if let Some(target) = bound_target.as_ref().filter(|_| receipts_qualify) {
            commit_bound_delivery_receipts(
                &storage,
                &canonical_repo,
                &delivery_refs,
                target,
                "locate_expand",
            );
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use priornoesis_locate::MemoryValidationStatus;
    use std::cell::RefCell;
    use std::rc::Rc;

    struct TraceWriter {
        fail_flush: bool,
        written: Vec<u8>,
        trace: Rc<RefCell<Vec<&'static str>>>,
        write_logged: bool,
    }

    impl Write for TraceWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            if !self.write_logged {
                self.trace.borrow_mut().push("write_ok");
                self.write_logged = true;
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.trace.borrow_mut().push("flush_attempted");
            if self.fail_flush {
                self.trace.borrow_mut().push("flush_err_broken_pipe");
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "simulated broken pipe",
                ))
            } else {
                self.trace.borrow_mut().push("flush_ok");
                Ok(())
            }
        }
    }

    #[test]
    fn l6_a4_58_59_write_flush_and_maybe_commit_flush_failure_skips_commit() {
        let trace = Rc::new(RefCell::new(Vec::new()));
        let mut writer = TraceWriter {
            fail_flush: true,
            written: Vec::new(),
            trace: Rc::clone(&trace),
            write_logged: false,
        };
        let payload = b"compact output payload\n";
        let commit_trace = Rc::clone(&trace);
        let code = write_flush_and_maybe_commit(&mut writer, payload, || {
            commit_trace.borrow_mut().push("commit_invoked");
        });
        assert_eq!(code, ExitCode::TransientError);
        assert_eq!(code as i32, 13);
        assert_eq!(writer.written, payload);
        assert_eq!(
            *trace.borrow(),
            vec!["write_ok", "flush_attempted", "flush_err_broken_pipe"]
        );
    }

    #[test]
    fn l6_a4_58_59_write_flush_and_maybe_commit_success_invokes_commit() {
        let trace = Rc::new(RefCell::new(Vec::new()));
        let mut writer = TraceWriter {
            fail_flush: false,
            written: Vec::new(),
            trace: Rc::clone(&trace),
            write_logged: false,
        };
        let payload = b"compact output payload\n";
        let commit_trace = Rc::clone(&trace);
        let code = write_flush_and_maybe_commit(&mut writer, payload, || {
            commit_trace.borrow_mut().push("commit_invoked");
        });
        assert_eq!(code, ExitCode::Ok);
        assert_eq!(code as i32, 0);
        assert_eq!(writer.written, payload);
        assert_eq!(
            *trace.borrow(),
            vec!["write_ok", "flush_attempted", "flush_ok", "commit_invoked"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn l6_a1_56_private_cache_stat_rejects_wrong_owner_wrong_mode_and_symlink() {
        let uid: u32 = 1000;
        assert_eq!(
            verify_private_cache_dir_stat(uid, false, uid.wrapping_add(1), 0o700),
            Err("INSECURE_CACHE_DIR")
        );
        assert_eq!(
            verify_private_cache_dir_stat(uid, false, uid, 0o755),
            Err("INSECURE_CACHE_DIR")
        );
        assert_eq!(
            verify_private_cache_dir_stat(uid, true, uid, 0o700),
            Err("INSECURE_CACHE_DIR")
        );
        assert_eq!(
            verify_private_cache_dir_stat(uid, false, uid, 0o700),
            Ok(())
        );
    }

    fn test_brief_l4_fixture() -> L4Result {
        use priornoesis_graph::{
            DocstringScanStatus, FileCapability, FileId, LexicalPartition, NodeAstFp, NodeId,
            OrderingScope,
        };
        use priornoesis_locate::{
            CandidateSource, DocstringCoverageRecord, HarvestChannel, ImpactDiagnostics,
            JudgmentDiagnostics, L4ImpactResult, L4MemoryContext, L4ResourceAccounting,
            MatchedSymbol, MemoryReasonCode, PartitionCoverageRecord, RankTier,
            RetrievalCompleteness, RetrievalVocabularyScope, ShortlistCandidate,
            ShortlistDiagnostics, ShortlistResult, ValidatedAnchorRecord,
        };
        use priornoesis_memory::{
            AnchorState, BoundedMemoryLoadDiagnostics, ConflictPartnerSummary,
            HumanAuthorityStrength, L4ConservativeDecayResult, L4DecaySuppressionReason,
            LoadedMemoryLink, TechnicalEvidenceStrength,
        };

        let partition_cov = |partition| PartitionCoverageRecord {
            partition,
            executed: true,
            floor_requested: 0,
            floor_satisfied: 0,
            allocated_slots: 10,
            raw_eligible_returned: 2,
            exact_eligible_total: Some(2),
            fetch_limit: 40,
            proven_truncated_at_fetch: false,
            hit_cap_possibly_saturated: false,
            raw_fetch_limit_zero: false,
            floor_limited_by_raw_fetch: false,
            scope_filter_applied_post_fetch: false,
            dropped_by_stage1_wide_limit: 0,
        };

        L4Result {
            shortlist: ShortlistResult {
                view_generation_id: "vg_test_1".to_string(),
                shortlist: vec![
                    ShortlistCandidate {
                        rel_path: "src/alpha.rs".to_string(),
                        file_id: Some(FileId(1)),
                        view_generation_id: "vg_test_1".to_string(),
                        source: CandidateSource::BaseSnapshot,
                        tier: RankTier::ShortNameExact,
                        identity_pinned: false,
                        best_channel: HarvestChannel::ShortNameExact,
                        channels: vec![HarvestChannel::ShortNameExact],
                        partition_local_rank: Some(0),
                        judge_score: None,
                        matched_symbols: vec![MatchedSymbol {
                            node_id: NodeId(7),
                            canonical_key: "rust::src/alpha.rs::fn#alpha_fn".to_string(),
                            name: "alpha_fn".to_string(),
                            kind: "function".to_string(),
                            start_line: 10,
                            end_line: 25,
                            ast_fp: NodeAstFp::Prefix64PreFilterOnly {
                                prefix: [1, 2, 3, 4, 5, 6, 7, 8],
                            },
                        }],
                        file_capability: Some(FileCapability {
                            language: "rust".to_string(),
                            analysis_tier: 1,
                            parse_status: "ok".to_string(),
                            symbol_resolution: "ast_v2_local".to_string(),
                            call_graph: "rust_ast_v2_cross_file".to_string(),
                            unresolved_references: 0,
                        }),
                        community: None,
                        docstring_evidence: None,
                    },
                    ShortlistCandidate {
                        rel_path: "src/broken.rs".to_string(),
                        file_id: Some(FileId(2)),
                        view_generation_id: "vg_test_1".to_string(),
                        source: CandidateSource::DirtyDelta,
                        tier: RankTier::VerifiedLexicalOnly,
                        identity_pinned: false,
                        best_channel: HarvestChannel::LexicalSearchDelta,
                        channels: vec![HarvestChannel::LexicalSearchDelta],
                        partition_local_rank: Some(0),
                        judge_score: None,
                        matched_symbols: Vec::new(),
                        file_capability: Some(FileCapability {
                            language: "rust".to_string(),
                            analysis_tier: 1,
                            parse_status: "partial_error".to_string(),
                            symbol_resolution: "ast_v2_local".to_string(),
                            call_graph: "unavailable".to_string(),
                            unresolved_references: 3,
                        }),
                        community: None,
                        docstring_evidence: None,
                    },
                ],
                diagnostics: ShortlistDiagnostics {
                    target_k_before_budget: 2,
                    selected_indices_before_budget: vec![0, 1],
                    shortlist_len: 2,
                    estimated_context_bytes: 512,
                    context_byte_budget: 32_768,
                    tokenizer_model_independent_note: "byte-bounded",
                    requested_pinned_identities: 0,
                    resolved_pinned_identities: 0,
                    retained_pinned_identities: 0,
                    missing_absent_or_shadowed: 0,
                    missing_out_of_scope: 0,
                    trivially_short_circuited: false,
                    reasons: Vec::new(),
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
                    synthetic_unverified: false,
                },
                judgment: JudgmentDiagnostics {
                    status: JudgmentStatus::SkippedOfflinePolicy,
                    backend_call_count: 0,
                    fallback_used: false,
                    judged_window_count: 2,
                    excluded_oversized_path_candidates: 0,
                    admitted_positions: vec![0, 1],
                    unknown_qids: Vec::new(),
                    refused_qids: Vec::new(),
                    query_truncated: false,
                    candidate_meta_trimmed: false,
                    lint_ok: true,
                },
                completeness: RetrievalCompleteness {
                    summary: RetrievalSummaryStatus::CompleteWithinObservedScope,
                    vocabulary_scope: RetrievalVocabularyScope::IndexedPathSymbolAndBoundedStoredDocstrings,
                    core_capability_unavailable: false,
                    capability_unavailable: false,
                    optional_metadata_unavailable: false,
                    unsupported_capabilities: Vec::new(),
                    unverified_external: false,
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
                    empty_is_not_proof_of_source_absence: false,
                    empty_is_not_proof_of_indexed_absence: false,
                    channel_coverage: Vec::new(),
                    delta_partition: partition_cov(LexicalPartition::Delta),
                    base_partition: partition_cov(LexicalPartition::Base),
                    docstring_coverage: DocstringCoverageRecord {
                        status: DocstringScanStatus::CompleteScan,
                        limit_hit: None,
                        nodes_inspected: 4,
                        non_empty_docstrings_inspected: 1,
                        docstring_bytes_inspected: 64,
                        per_node_truncations: 0,
                        raw_matches_observed: 1,
                        matching_files_observed: 1,
                        truncated_file_candidates: 0,
                    },
                    documented_limitations: Vec::new(),
                },
            },
            impact: L4ImpactResult {
                seeds: Vec::new(),
                outgoing_relations: Vec::new(),
                incoming_relations: Vec::new(),
                historical_base_reports: None,
                diagnostics: ImpactDiagnostics {
                    completeness_status: ImpactCompletenessStatus::ObservedRelationsCompleteInSupportedView,
                    statuses_observed: vec![
                        ImpactCompletenessStatus::ObservedRelationsCompleteInSupportedView,
                    ],
                    ordering_scope: OrderingScope::CompleteObservedOrder,
                    incoming_may_miss_unresolved_external_callers: true,
                    empty_is_not_proof_of_source_absence: true,
                    aggregate_budget_reset_per_seed: false,
                    raw_edge_records_inspected: 4,
                    remaining_aggregate_raw_budget: 2044,
                    peer_metadata_lookups: 2,
                    shadowed_records_filtered: 0,
                    truncated_by_budget: false,
                    intermediate_logical_bytes_used: 128,
                    dto_logical_bytes: 256,
                    recursive_traversal_hops_max: 1,
                    notes: Vec::new(),
                },
                seed_communities: Vec::new(),
                community_peers: Vec::new(),
                peer_status: Some(CommunityPeerStatus::Empty),
                peer_file_records_inspected: 2,
                linked_tests: Vec::new(),
                rationale_provenance: Vec::new(),
            },
            memory: L4MemoryContext {
                advisories: vec![ValidatedMemoryAdvisory {
                    store_key: "store_k_test".to_string(),
                    shard_id: "mem_test_1".to_string(),
                    kind_raw: "HIDDEN_INVARIANT".to_string(),
                    scope_raw: "repository".to_string(),
                    trust_raw: "REFERENCE_CONFIRMED".to_string(),
                    status_raw: "active".to_string(),
                    source_commit: Some("abcdef123456".to_string()),
                    recorded_branch: None,
                    statement: "Keep retry backoff bounded | check \"line\" \nnextline".to_string(),
                    evidence_raw: "commit:abcdef123456".to_string(),
                    evidence_meta_json: "{\"commit\":\"abcdef123456\"}".to_string(),
                    anchor_display: "src/alpha.rs::alpha_fn".to_string(),
                    anchors: vec![ValidatedAnchorRecord {
                        anchor_id: "anc_1".to_string(),
                        file_path: "src/alpha.rs".to_string(),
                        symbol_name: Some("alpha_fn".to_string()),
                        canonical_key: Some("rust::src/alpha.rs::fn#alpha_fn".to_string()),
                        signature_hash: Some("sig_secret_internal".to_string()),
                        fp_v1_legacy: Some("v1_internal_hash".to_string()),
                        fp_v2_ast: Some("v2_internal_ast_hash".to_string()),
                        last_state_in_db: AnchorState::AnchorUnchanged,
                        verified_state: AnchorState::CodeModifiedSinceSaved,
                        session_coherence: priornoesis_locate::SessionCoherenceState::CoherentWithStage0Capture,
                        verification_quality: priornoesis_locate::AnchorVerificationQuality::FullAstV2Mismatch,
                    }],
                    links: vec![LoadedMemoryLink {
                        src_shard_id: "mem_test_1".to_string(),
                        dst_shard_id: "mem_test_2".to_string(),
                        link_type: "corroborates".to_string(),
                    }],
                    conflict_partners: vec![ConflictPartnerSummary {
                        partner_id: "mem_conflict_9".to_string(),
                        kind_raw: "COSTLY_DEAD_END".to_string(),
                        trust_raw: "TENTATIVE".to_string(),
                        status_raw: "active".to_string(),
                        statement: "Conflicting assumption".to_string(),
                    }],
                    validation: priornoesis_locate::MemoryValidationVector {
                        store_access: MemoryValidationStatus::Available,
                        session_coherence: priornoesis_locate::SessionCoherenceState::CoherentWithStage0Capture,
                        resolver_authority: priornoesis_locate::ResolverAuthority::VerifiedNativeUnifiedResolver,
                        anchor_verification_quality: priornoesis_locate::AnchorVerificationQuality::FullAstV2Mismatch,
                        anchor_state: AnchorState::CodeModifiedSinceSaved,
                        git_ancestry: priornoesis_locate::LocateGitAncestryState::Unknown,
                        applicability: priornoesis_memory::ShardApplicability::Uncertain,
                        technical_evidence: TechnicalEvidenceStrength::WeakCommitAssociation,
                        human_authority: HumanAuthorityStrength::None,
                        binding_authority_granted: false,
                        semantic_consistency: priornoesis_locate::SemanticConsistencyState::NotEvaluatedFreeText,
                        decay: L4ConservativeDecayResult {
                            effective_ts: 1700000000.0,
                            age_days: 5.0,
                            raw_weight: 0.962222,
                            rounded_weight: 0.962222,
                            half_life_days: 90.0,
                            corroboration_multiplier: 1.0,
                            clamped_future_skew: false,
                            skew_secs: 0.0,
                            corroboration_refresh_suspect: false,
                            below_threshold: false,
                            suppression_reason: Some(L4DecaySuppressionReason::BelowInfluenceThreshold),
                        },
                        influence_state: priornoesis_locate::MemoryInfluenceState::AdvisoryWithCaveat,
                        may_override_graph: false,
                        reason_codes: vec![
                            MemoryReasonCode::FreeTextNotSemanticallyEvaluated,
                            MemoryReasonCode::ConflictGroupPreserved,
                        ],
                        caveats: vec!["Verify modified implementation directly.".to_string()],
                    },
                }],
                diagnostics: MemoryContextDiagnostics {
                    status: MemoryValidationStatus::PartialBudgetOrRowSkipped,
                    status_reason: "Row skipped by budget".to_string(),
                    live_wal_deferred_to_l5: true,
                    regime_b_activated: false,
                    production_memory_availability_completed_by_l4: false,
                    load_diagnostics: BoundedMemoryLoadDiagnostics {
                        shard_rows_truncated: true,
                        truncated_by_budget_or_malformed: true,
                        intermediate_bytes_used: 4096,
                        ..BoundedMemoryLoadDiagnostics::default()
                    },
                    anchor_files_read: 3,
                    clean_anchor_source_bytes_read: 1024,
                    dirty_anchor_source_bytes_charged: 0,
                    aggregate_anchor_source_bytes_read: 1024,
                    anchor_source_budget_rejections: 1,
                    git_ancestry_checks_run: 1,
                    truncated_by_dto_budget: false,
                    dto_logical_bytes: 2048,
                    notes: vec!["bounded note".to_string()],
                    observed_store_key: String::new(),
                    observed_memory_revision: MemoryRevisionObservation::unestablished(),
                    observed_memory_state_fingerprint: None,
                },
            },
            accounting: L4ResourceAccounting {
                l4_envelope_fixed_bytes: 128,
                shortlist_logical_bytes: 512,
                impact_logical_bytes: 256,
                memory_logical_bytes: 2048,
                total_l4_dto_bytes: 2944,
                max_total_l4_dto_bytes: 262_144,
                shortlist_preserved_unmodified: true,
                pre_clone_shortlist_gate_passed: true,
                total_budget_trimmed_optional_l4: false,
            },
            provenance_verified: true,
            l4_limitations: vec!["Bounded L4"],
        }
    }

    #[test]
    fn brief_projection_is_path_only_even_with_populated_upstream_symbols() {
        let l4 = test_brief_l4_fixture();
        let rid = format!("loc_{}", "a".repeat(64));
        let proj = build_brief_projection(
            Path::new("."),
            &rid,
            true,
            2_000_000_000.0,
            FreshnessStateKind::UsableFresh,
            true,
            &[],
            &l4,
        );
        let jv = proj.to_json_value();
        let txt = render_brief_text(&proj);

        assert_eq!(jv["detail"], "brief");
        assert_eq!(jv["status"]["range_mode"], "path_only_v1");
        assert_eq!(jv["candidates"].as_array().unwrap().len(), 2);
        assert_eq!(jv["candidates"][0]["index"], 0);
        assert_eq!(jv["candidates"][0]["rel_path"], "src/alpha.rs");
        assert!(jv["candidates"][0]["range"].is_null());
        assert_eq!(jv["candidates"][0]["limitations"], json!([]));
        assert_eq!(jv["candidates"][1]["rel_path"], "src/broken.rs");
        assert!(jv["candidates"][1]["range"].is_null());
        assert_eq!(
            jv["candidates"][1]["limitations"],
            json!([
                "parse_status=partial_error",
                "call_graph=unavailable",
                "unresolved_references=3"
            ])
        );
        assert!(txt.contains("range=none"));
        assert!(!txt.contains("L10-L25"));
    }

    #[test]
    fn brief_retrieval_qualifications_distinguish_unavailable_trimmed_and_absence_semantics() {
        use priornoesis_graph::DocstringScanStatus;
        use priornoesis_locate::RetrievalVocabularyScope;

        // Case 1: Unavailable optional capability + limited vocabulary + non-exhaustive + empty retrieval disclaimers (not trimmed)
        let mut l4_unavail = test_brief_l4_fixture();
        l4_unavail.shortlist.completeness.vocabulary_scope =
            RetrievalVocabularyScope::IndexedPathAndSymbolTokensOnly;
        l4_unavail.shortlist.completeness.exhaustive_repository_source_search = false;
        l4_unavail.shortlist.completeness.core_capability_unavailable = false;
        l4_unavail.shortlist.completeness.capability_unavailable = true;
        l4_unavail.shortlist.completeness.optional_metadata_unavailable = true;
        l4_unavail.shortlist.completeness.unsupported_capabilities =
            vec!["unresolved_items", "stored_docstring_discovery"];
        l4_unavail.shortlist.completeness.docstring_coverage.status =
            DocstringScanStatus::UnsupportedCapability;
        l4_unavail.shortlist.completeness.scope_filter_applied_post_fetch = true;
        l4_unavail
            .shortlist
            .completeness
            .partition_floor_reduced_by_pinned_precedence = true;
        l4_unavail.shortlist.completeness.empty_is_not_proof_of_absence = true;
        l4_unavail
            .shortlist
            .completeness
            .empty_is_not_proof_of_source_absence = true;
        l4_unavail
            .shortlist
            .completeness
            .empty_is_not_proof_of_indexed_absence = true;
        l4_unavail.shortlist.diagnostics.optional_metadata_trimmed = false;
        l4_unavail.impact.diagnostics.empty_is_not_proof_of_source_absence = false;

        let rid1 = format!("loc_{}", "f".repeat(64));
        let proj1 = build_brief_projection(
            Path::new("."),
            &rid1,
            true,
            2_000_000_000.0,
            FreshnessStateKind::UsableFresh,
            false,
            &[],
            &l4_unavail,
        );
        let jv1 = proj1.to_json_value();
        let txt1 = render_brief_text(&proj1);

        assert_eq!(jv1["status"]["optional_metadata_trimmed"], false);
        assert_eq!(jv1["status"]["core_capability_unavailable"], false);
        assert_eq!(
            jv1["retrieval_qualifications"]["vocabulary_scope"],
            "indexed_path_and_symbol_tokens_only"
        );
        assert_eq!(
            jv1["retrieval_qualifications"]["exhaustive_repository_source_search"],
            false
        );
        assert_eq!(jv1["retrieval_qualifications"]["capability_unavailable"], true);
        assert_eq!(jv1["retrieval_qualifications"]["optional_metadata_unavailable"], true);
        assert_eq!(
            jv1["retrieval_qualifications"]["unsupported_capabilities"],
            json!(["unresolved_items", "stored_docstring_discovery"])
        );
        assert_eq!(
            jv1["retrieval_qualifications"]["docstring_scan_status"],
            "unsupported_capability"
        );
        assert_eq!(jv1["retrieval_qualifications"]["scope_filter_applied_post_fetch"], true);
        assert_eq!(
            jv1["retrieval_qualifications"]["partition_floor_reduced_by_pinned_precedence"],
            true
        );
        assert_eq!(jv1["retrieval_qualifications"]["empty_is_not_proof_of_absence"], true);
        assert_eq!(
            jv1["retrieval_qualifications"]["empty_is_not_proof_of_source_absence"],
            true
        );
        assert_eq!(
            jv1["retrieval_qualifications"]["empty_is_not_proof_of_indexed_absence"],
            true
        );
        assert_eq!(jv1["impact_counts"]["max_hops"], 1);
        assert_eq!(jv1["impact_counts"]["empty_is_not_proof_of_source_absence"], false);

        let rq_line1 = txt1
            .lines()
            .find(|l| l.starts_with("  retrieval_qualifications: "))
            .expect("missing retrieval_qualifications line");
        assert!(rq_line1.contains("vocabulary_scope=indexed_path_and_symbol_tokens_only"));
        assert!(rq_line1.contains("exhaustive_source_search=false"));
        assert!(rq_line1.contains("capability_unavailable=true"));
        assert!(rq_line1.contains("optional_metadata_unavailable=true"));
        assert!(
            rq_line1.contains("unsupported_capabilities=[\"unresolved_items\",\"stored_docstring_discovery\"]")
        );
        assert!(rq_line1.contains("docstring_scan=unsupported_capability"));
        assert!(rq_line1.contains("post_fetch_scope_filter=true"));
        assert!(rq_line1.contains("partition_floor_reduced=true"));
        assert!(rq_line1.contains("empty_not_proof_of_absence=true"));
        assert!(rq_line1.contains("empty_not_proof_of_source_absence=true"));
        assert!(rq_line1.contains("empty_not_proof_of_indexed_absence=true"));
        let st_line1 = txt1.lines().find(|l| l.starts_with("  status: ")).unwrap();
        assert!(st_line1.contains("metadata_trimmed=false"));
        let ic_line1 = txt1.lines().find(|l| l.starts_with("  impact_counts: ")).unwrap();
        assert!(ic_line1.contains("max_hops=1"));
        assert!(ic_line1.contains("empty_not_proof_of_absence=false"));

        // Case 2: Budget-trimmed optional metadata (not capability-unavailable); retrieval non-empty vs impact absence true
        let mut l4_trim = test_brief_l4_fixture();
        l4_trim.shortlist.completeness.optional_metadata_unavailable = false;
        l4_trim.shortlist.completeness.unsupported_capabilities = Vec::new();
        l4_trim.shortlist.completeness.capability_unavailable = false;
        l4_trim.shortlist.diagnostics.optional_metadata_trimmed = true;
        l4_trim.shortlist.completeness.empty_is_not_proof_of_absence = false;
        l4_trim.shortlist.completeness.empty_is_not_proof_of_source_absence = false;
        l4_trim.shortlist.completeness.empty_is_not_proof_of_indexed_absence = false;
        l4_trim.impact.diagnostics.empty_is_not_proof_of_source_absence = true;

        let rid2 = format!("loc_{}", "1".repeat(64));
        let proj2 = build_brief_projection(
            Path::new("."),
            &rid2,
            true,
            2_000_000_000.0,
            FreshnessStateKind::UsableFresh,
            false,
            &[],
            &l4_trim,
        );
        let jv2 = proj2.to_json_value();
        let txt2 = render_brief_text(&proj2);

        assert_eq!(jv2["status"]["optional_metadata_trimmed"], true);
        assert_eq!(jv2["retrieval_qualifications"]["optional_metadata_unavailable"], false);
        assert_eq!(jv2["retrieval_qualifications"]["unsupported_capabilities"], json!([]));
        assert_eq!(jv2["retrieval_qualifications"]["empty_is_not_proof_of_source_absence"], false);
        assert_eq!(jv2["impact_counts"]["empty_is_not_proof_of_source_absence"], true);
        assert!(jv2["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").starts_with("OPTIONAL_METADATA_TRIMMED:")));
        let rq_line2 = txt2
            .lines()
            .find(|l| l.starts_with("  retrieval_qualifications: "))
            .unwrap();
        assert!(rq_line2.contains("optional_metadata_unavailable=false"));
        assert!(rq_line2.contains("empty_not_proof_of_source_absence=false"));
        let st_line2 = txt2.lines().find(|l| l.starts_with("  status: ")).unwrap();
        assert!(st_line2.contains("metadata_trimmed=true"));
        assert!(txt2.contains("OPTIONAL_METADATA_TRIMMED:"));
        let ic_line2 = txt2.lines().find(|l| l.starts_with("  impact_counts: ")).unwrap();
        assert!(ic_line2.contains("empty_not_proof_of_absence=true"));
    }

    #[test]
    fn brief_memory_projection_preserves_operative_fields_and_omits_forensic_hashes() {
        let l4 = test_brief_l4_fixture();
        let refs = build_delivery_refs(&l4.memory.advisories);
        let rid = format!("loc_{}", "b".repeat(64));
        let proj = build_brief_projection(
            Path::new("."),
            &rid,
            true,
            2_000_000_000.0,
            FreshnessStateKind::UsableFresh,
            true,
            &[],
            &l4,
        );
        let jv = proj.to_json_value();
        let json_s = serde_json::to_string_pretty(&jv).unwrap();
        let txt = render_brief_text(&proj);

        assert_eq!(jv["memory"]["enabled"], true);
        assert_eq!(jv["memory"]["advisory_count"], refs.len());
        let expected_adv = &jv["memory"]["advisories"][0];
        let txt_adv_line = txt
            .lines()
            .find_map(|l| l.strip_prefix("  memory_advisory: "))
            .expect("missing memory_advisory line in Brief text");
        let parsed_txt_adv: Value = serde_json::from_str(txt_adv_line).unwrap();

        // Independently verify all operative fields against fixture constants in BOTH JSON and Text
        for (mode, adv) in [("JSON", expected_adv), ("Text", &parsed_txt_adv)] {
            assert_eq!(adv["shard_id"], "mem_test_1", "{mode}");
            assert_eq!(adv["store_key"], "store_k_test", "{mode}");
            assert_eq!(
                adv["statement"],
                "Keep retry backoff bounded | check \"line\" \nnextline",
                "{mode}"
            );
            assert_eq!(adv["evidence_raw"], "commit:abcdef123456", "{mode}");
            assert_eq!(adv["evidence_meta_json"], "{\"commit\":\"abcdef123456\"}", "{mode}");
            assert_eq!(adv["anchors"][0]["anchor_id"], "anc_1", "{mode}");
            assert_eq!(
                adv["conflict_partners"],
                json!([{
                    "partner_id": "mem_conflict_9",
                    "kind_raw": "COSTLY_DEAD_END",
                    "trust_raw": "TENTATIVE",
                    "status_raw": "active",
                    "statement": "Conflicting assumption"
                }]),
                "{mode}"
            );
            assert_eq!(
                adv["links"],
                json!([{
                    "src_shard_id": "mem_test_1",
                    "dst_shard_id": "mem_test_2",
                    "link_type": "corroborates"
                }]),
                "{mode}"
            );
            assert_eq!(adv["validation"]["store_access"], "available", "{mode}");
            assert_eq!(
                adv["validation"]["session_coherence"],
                "CoherentWithStage0Capture",
                "{mode}"
            );
            assert_eq!(
                adv["validation"]["resolver_authority"],
                "VerifiedNativeUnifiedResolver",
                "{mode}"
            );
            assert_eq!(
                adv["validation"]["anchor_verification_quality"],
                "FullAstV2Mismatch",
                "{mode}"
            );
            assert_eq!(
                adv["validation"]["anchor_state"],
                "CODE_MODIFIED_SINCE_SAVED",
                "{mode}"
            );
            assert_eq!(
                adv["validation"]["technical_evidence"],
                "WeakCommitAssociation",
                "{mode}"
            );
            assert_eq!(adv["validation"]["human_authority"], "None", "{mode}");
            assert_eq!(adv["validation"]["binding_authority_granted"], false, "{mode}");
            assert_eq!(
                adv["validation"]["semantic_consistency"],
                "NotEvaluatedFreeText",
                "{mode}"
            );
            assert_eq!(
                adv["validation"]["influence_state"],
                "AdvisoryWithCaveat",
                "{mode}"
            );
            assert_eq!(adv["validation"]["may_override_graph"], false, "{mode}");
            assert_eq!(
                adv["validation"]["reason_codes"],
                json!(["FreeTextNotSemanticallyEvaluated", "ConflictGroupPreserved"]),
                "{mode}"
            );
            assert_eq!(
                adv["validation"]["caveats"],
                json!(["Verify modified implementation directly."]),
                "{mode}"
            );
            assert_eq!(adv["validation"]["decay"]["age_days"], 5.0, "{mode}");
            assert_eq!(adv["validation"]["decay"]["rounded_weight"], 0.962222, "{mode}");
            assert_eq!(adv["validation"]["decay"]["clamped_future_skew"], false, "{mode}");
            assert_eq!(
                adv["validation"]["decay"]["corroboration_refresh_suspect"],
                false,
                "{mode}"
            );
            assert_eq!(adv["validation"]["decay"]["below_threshold"], false, "{mode}");
            assert_eq!(
                adv["validation"]["decay"]["suppression_reason"],
                "below_influence_threshold",
                "{mode}"
            );
        }

        // Material truncation & diagnostics verified in BOTH JSON and Text
        assert_eq!(jv["memory"]["diagnostics"]["status"], "partial_budget_or_row_skipped");
        assert_eq!(jv["memory"]["diagnostics"]["status_reason"], "Row skipped by budget");
        assert_eq!(jv["memory"]["diagnostics"]["truncated_by_dto_budget"], false);
        assert_eq!(jv["memory"]["diagnostics"]["anchor_source_budget_rejections"], 1);
        assert_eq!(jv["memory"]["diagnostics"]["load_truncated_or_skipped"], true);
        assert_eq!(
            jv["memory"]["diagnostics"]["load_truncations"],
            json!(["shard_rows_truncated", "truncated_by_budget_or_malformed"])
        );
        assert_eq!(jv["memory"]["diagnostics"]["notes"], json!(["bounded note"]));

        let txt_mem_diag = txt.lines().find(|l| l.starts_with("  memory: ")).unwrap();
        assert!(txt_mem_diag.contains("status=partial_budget_or_row_skipped"));
        assert!(txt_mem_diag.contains("advisories=1"));
        assert!(txt_mem_diag.contains("truncated_dto=false"));
        assert!(txt_mem_diag.contains("budget_rejections=1"));
        assert!(txt_mem_diag.contains("load_truncated=true"));
        assert!(
            txt_mem_diag.contains("load_truncations=[\"shard_rows_truncated\",\"truncated_by_budget_or_malformed\"]")
        );
        assert!(txt_mem_diag.contains("reason=\"Row skipped by budget\""));
        assert!(txt.contains("  memory_note: \"bounded note\""));

        // Forensic hashes, decay intermediates & pure internal counters omitted in both JSON & Text
        for omitted in [
            "fp_v1_legacy",
            "fp_v2_ast",
            "signature_hash",
            "anchor_files_read",
            "clean_anchor_source_bytes_read",
            "dto_logical_bytes",
            "intermediate_bytes_used",
            "regime_b_activated",
            "effective_ts",
            "raw_weight",
            "half_life_days",
            "corroboration_multiplier",
            "skew_secs",
        ] {
            assert!(!json_s.contains(omitted), "JSON leaked omitted field {omitted}");
            assert!(!txt.contains(omitted), "Text leaked omitted field {omitted}");
        }
    }

    #[test]
    fn brief_impact_counts_preserves_incomplete_and_unknown_states() {
        let mut l4 = test_brief_l4_fixture();
        l4.impact.peer_status = None;
        l4.impact.diagnostics.completeness_status = ImpactCompletenessStatus::UnsupportedByView;
        l4.impact.diagnostics.truncated_by_budget = true;
        let rid = format!("loc_{}", "c".repeat(64));
        let proj = build_brief_projection(
            Path::new("."),
            &rid,
            true,
            2_000_000_000.0,
            FreshnessStateKind::UsableWithDirtyOverlay,
            false,
            &[],
            &l4,
        );
        let jv = proj.to_json_value();
        let txt = render_brief_text(&proj);

        assert_eq!(jv["impact_counts"]["observed_only"], true);
        assert!(jv["impact_counts"]["peer_status"].is_null());
        assert_eq!(jv["impact_counts"]["completeness_status"], "unsupported_by_view");
        assert_eq!(jv["impact_counts"]["truncated_by_budget"], true);
        assert_eq!(jv["impact_counts"]["empty_is_not_proof_of_source_absence"], true);
        assert_eq!(jv["memory"]["enabled"], false);
        assert_eq!(jv["memory"]["status"], "disabled_by_flag");
        assert!(jv["memory"]["diagnostics"].is_null());
        assert!(txt.contains("completeness=unsupported_by_view"));
        assert!(txt.contains("peer_status=null"));
    }

    #[test]
    fn brief_expand_section_and_text_escaping_injection_safety() {
        let l4 = test_brief_l4_fixture();
        let rid = format!("loc_{}", "d".repeat(64));
        let warnings = vec!["warn\nFAKE_LINE: inject | \"quoted\"".to_string()];

        let proj_cached = build_brief_projection(
            Path::new("/tmp/my repo's path"),
            &rid,
            true,
            2_000_000_123.0,
            FreshnessStateKind::UsableFresh,
            true,
            &warnings,
            &l4,
        );
        let jv_c = proj_cached.to_json_value();
        let txt_c = render_brief_text(&proj_cached);
        assert_eq!(jv_c["expand"]["available"], true);
        assert_eq!(jv_c["expand"]["retention_seconds"], 86_400);
        assert!(jv_c["expand"]["command_template"]
            .as_str()
            .unwrap()
            .contains("'/tmp/my repo'\\''s path'"));
        assert!(!txt_c.contains("\nFAKE_LINE:"));

        let proj_uncached = build_brief_projection(
            Path::new("."),
            &rid,
            false,
            2_000_000_123.0,
            FreshnessStateKind::UsableFresh,
            true,
            &[],
            &l4,
        );
        let jv_u = proj_uncached.to_json_value();
        assert_eq!(jv_u["expand"]["available"], false);
        assert!(jv_u["expand"]["result_id"].is_null());
        assert_eq!(jv_u["expand"]["sections"], json!([]));
        assert!(jv_u["expand"]["command_template"].is_null());
        assert!(jv_u["expand"]["retention_seconds"].is_null());
    }

    #[test]
    fn brief_write_flush_and_maybe_commit_broken_pipe_skips_receipts() {
        let l4 = test_brief_l4_fixture();
        let rid = format!("loc_{}", "e".repeat(64));
        let proj = build_brief_projection(
            Path::new("."),
            &rid,
            true,
            2_000_000_000.0,
            FreshnessStateKind::UsableFresh,
            true,
            &[],
            &l4,
        );
        let txt = render_brief_text(&proj);
        let trace = Rc::new(RefCell::new(Vec::new()));
        let mut writer = TraceWriter {
            fail_flush: true,
            written: Vec::new(),
            trace: Rc::clone(&trace),
            write_logged: false,
        };
        let commit_trace = Rc::clone(&trace);
        let code = write_flush_and_maybe_commit(&mut writer, txt.as_bytes(), || {
            commit_trace.borrow_mut().push("commit_invoked");
        });
        assert_eq!(code, ExitCode::TransientError);
        assert_eq!(code as i32, 13);
        assert!(!trace.borrow().contains(&"commit_invoked"));
    }

    #[test]
    fn memory_04b_r1_locate_pre_emission_epoch_binding_and_flush_advance_safety() {
        use priornoesis_core::{DeliveryScope, Platform};
        use priornoesis_memory::recall::prepare_hook_session_recall;
        use priornoesis_memory::{upsert_memory_shard, ShardScope, UpsertRequest};
        use priornoesis_storage::StoragePaths;
        use rusqlite::params;

        struct FlushHookWriter<F: FnMut() -> std::io::Result<()>> {
            on_flush: F,
            buf: Vec<u8>,
        }
        impl<F: FnMut() -> std::io::Result<()>> Write for FlushHookWriter<F> {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                self.buf.extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                (self.on_flush)()
            }
        }

        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::write(repo.join("src/lib.rs"), "pub fn f() {}\n").unwrap();
        for args in [
            vec!["init", "-b", "main"],
            vec!["config", "user.email", "t@example.com"],
            vec!["config", "user.name", "Tester"],
            vec!["add", "."],
            vec!["commit", "-m", "init"],
        ] {
            let st = std::process::Command::new("git")
                .args(&args)
                .current_dir(&repo)
                .status()
                .unwrap();
            assert!(st.success());
        }
        let paths = StoragePaths {
            config_dir: td.path().join("cfg"),
            data_dir: td.path().join("data"),
            cache_dir: td.path().join("cache"),
            state_db_file: td.path().join("data/state.sqlite"),
            cache_db_file: td.path().join("cache/cache.sqlite"),
            backups_dir: td.path().join("data/backups"),
            migrations_dir: td.path().join("data/migrations"),
            graphs_dir: td.path().join("cache/graphs"),
        };
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        std::fs::create_dir_all(&paths.data_dir).unwrap();
        std::fs::create_dir_all(&paths.cache_dir).unwrap();
        let storage = StorageManager::from_paths(paths);

        let up = upsert_memory_shard(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: priornoesis_memory::ShardKind::OwnerPreference,
                statement: "Bound epoch Locate flush safety invariant".to_string(),
                anchors_raw: Vec::new(),
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: Vec::new(),
                scope: Some(ShardScope::Repository),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            None,
        )
        .unwrap();
        let skey = resolve_store_context(&repo).store_key;
        let refs = vec![DeliveredShardRef {
            id: up.shard.id.clone(),
            store_key: skey.clone(),
            state_sig: "dsig-v1:0123456789abcdef0123456789abcdef".to_string(),
            conflict_partners: Vec::new(),
        }];

        // Track claude|s_stable and claude|s_race at compact_epoch=0; leave claude|s_untracked untracked
        {
            let cdb = storage
                .open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
                .unwrap();
            cdb.conn()
                .execute(
                    "INSERT OR REPLACE INTO anchor_meters (host_session_key, platform, session_id, compact_epoch, lifecycle_tracked, last_compact_ts, meter_json, updated_at)
                     VALUES ('claude|s_stable', 'claude', 's_stable', 0, 1, 0.0, '{}', 1.0),
                            ('claude|s_race', 'claude', 's_race', 0, 1, 0.0, '{}', 1.0)",
                    [],
                )
                .unwrap();
        }

        // (a) Stable epoch 0 records receipt at epoch=0
        let bt_stable = bind_locate_delivery_target(
            &storage,
            &repo,
            &refs,
            Some("s_stable"),
            Some("claude"),
            None,
        )
        .unwrap();
        let mut w_ok = FlushHookWriter {
            on_flush: || Ok(()),
            buf: Vec::new(),
        };
        let code_a = write_flush_and_maybe_commit(&mut w_ok, b"ok", || {
            commit_bound_delivery_receipts(&storage, &repo, &refs, &bt_stable, "locate");
        });
        assert_eq!(code_a, ExitCode::Ok);
        {
            let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
            let scope_h = DeliveryScope {
                platform: Platform::Claude,
                store_key: skey.clone(),
                session_id: "s_stable".to_string(),
            }
            .scope_hash();
            let ep: i64 = cdb
                .conn()
                .query_row(
                    "SELECT compact_epoch FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1 AND shard_id = ?2",
                    params![scope_h, &up.shard.id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(ep, 0);
        }

        // (b) Epoch advances 0 -> 1 AFTER bind/emission and BEFORE commit -> MUST NOT record epoch-1 receipt
        let bt_race = bind_locate_delivery_target(
            &storage,
            &repo,
            &refs,
            Some("s_race"),
            Some("claude"),
            None,
        )
        .unwrap();
        let storage_for_flush = storage.clone();
        let mut w_race = FlushHookWriter {
            on_flush: move || {
                let cdb = storage_for_flush
                    .open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
                    .unwrap();
                cdb.conn()
                    .execute(
                        "UPDATE anchor_meters SET compact_epoch = 1 WHERE host_session_key = 'claude|s_race'",
                        [],
                    )
                    .unwrap();
                Ok(())
            },
            buf: Vec::new(),
        };
        let code_b = write_flush_and_maybe_commit(&mut w_race, b"ok", || {
            commit_bound_delivery_receipts(&storage, &repo, &refs, &bt_race, "locate");
        });
        assert_eq!(code_b, ExitCode::Ok);
        {
            let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
            let scope_race = DeliveryScope {
                platform: Platform::Claude,
                store_key: skey.clone(),
                session_id: "s_race".to_string(),
            }
            .scope_hash();
            let cnt: i64 = cdb
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1",
                    params![scope_race],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(cnt, 0, "mid-flush compaction must not commit misleading epoch-1 receipt");
        }
        // Confirm epoch-1 automatic hook recall for s_race is NOT suppressed!
        let rec_ep1 = prepare_hook_session_recall(&storage, &repo, Some("s_race"), Some("claude"), false);
        assert!(rec_ep1.banner.contains("Bound epoch Locate flush safety invariant"));

        // (c) Untracked at bind time remains None/fail-open even if tracking starts mid-flush
        let bt_untracked = bind_locate_delivery_target(
            &storage,
            &repo,
            &refs,
            Some("s_untracked"),
            Some("claude"),
            None,
        );
        assert!(bt_untracked.is_none());

        // (d) Broken-pipe flush skips commit even when epoch stays 0
        let bt_fail = bind_locate_delivery_target(
            &storage,
            &repo,
            &refs,
            Some("s_fail_flush"),
            Some("claude"),
            Some(2),
        )
        .unwrap();
        let mut w_fail = FlushHookWriter {
            on_flush: || Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe")),
            buf: Vec::new(),
        };
        let code_d = write_flush_and_maybe_commit(&mut w_fail, b"ok", || {
            commit_bound_delivery_receipts(&storage, &repo, &refs, &bt_fail, "locate");
        });
        assert_eq!(code_d, ExitCode::TransientError);
        let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let scope_fail = DeliveryScope {
            platform: Platform::Claude,
            store_key: skey,
            session_id: "s_fail_flush".to_string(),
        }
        .scope_hash();
        let cnt_fail: i64 = cdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1",
                params![scope_fail],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cnt_fail, 0);
    }
}
