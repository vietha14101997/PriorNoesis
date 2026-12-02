use clap::{Args, Subcommand, ValueEnum};
use jev_core::git::{find_nearest_git_root, git_snapshot, read_git_head_oid_bytes, resolve_store_context, GitHeadOidResult};
use jev_core::{framed_blake3_hex, now_unix_secs, ExitCode};
use jev_graph::{GraphPublisher, PublishOptions};
use jev_locate::{
    analyze_l4_verified, build_shortlist_verified_sealed, check_locate_result_applicability,
    compute_locate_result_id, evaluate_freshness_and_open, harvest_verified_from_session,
    judge_verified, rank_verified, FreshnessPolicy, GraphFreshnessState, HarvestBudgets,
    HarvestL3Policy, HarvestRequest, JudgmentPolicy, L4Policy, L4Request,
    LocateResultIdentityInputs, LocateResultOptionsBinding, RankPolicy, ShortlistPolicy,
    SourceApplicabilitySnapshot, Stage0Session, StoredApplicabilityBinding, HARD_MAX_SHORTLIST,
};
#[cfg(feature = "online")]
use jev_locate::{JudgmentConfig, ProductionLocateJevAdapter, HARD_MAX_JUDGE_CANDIDATES};
use jev_memory::recall::{read_compact_epoch, DeliveredShardRef};
use jev_memory::mark_shards_delivered;
use jev_storage::{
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
    #[arg(long = "allow-build", help = "Allow building/refreshing graph inside external cache_dir")]
    pub allow_build: bool,
    #[arg(long = "include-memory", help = "Include L4 read-only WAL Memory advisories")]
    pub include_memory: bool,
    #[arg(long = "no-cache-result", help = "Skip persisting result into cache.sqlite")]
    pub no_cache_result: bool,
    #[arg(long = "delivery-session", help = "Session ID for delivery receipt tracking")]
    pub delivery_session: Option<String>,
    #[arg(long = "delivery-platform", help = "Platform name for delivery receipt tracking")]
    pub delivery_platform: Option<String>,
    #[arg(long = "delivery-epoch", help = "Explicit compact epoch for delivery tracking")]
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
        help = "Serve valid expired/drifted result marked non-current with 0 delivery receipts"
    )]
    pub allow_stale: bool,
    #[arg(long = "delivery-session")]
    pub delivery_session: Option<String>,
    #[arg(long = "delivery-platform")]
    pub delivery_platform: Option<String>,
    #[arg(long = "delivery-epoch")]
    pub delivery_epoch: Option<i64>,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LocateDetail {
    Compact,
    Full,
}

impl LocateDetail {
    fn as_str(self) -> &'static str {
        match self {
            Self::Compact => "compact",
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

fn validate_locate_flags(args: &LocateArgs) -> Result<String, String> {
    let goal = args
        .goal
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing required non-empty --goal for `jev locate`.".to_string())?
        .to_string();
    if !(1..=HARD_MAX_SHORTLIST).contains(&args.top) {
        return Err(format!("--top ({}) must be in 1..={HARD_MAX_SHORTLIST}", args.top));
    }
    if !(1..=200).contains(&args.wide_limit) {
        return Err(format!("--wide-limit ({}) must be in 1..=200", args.wide_limit));
    }
    if !(1..=HARD_MAX_SHORTLIST).contains(&args.deep_limit) {
        return Err(format!(
            "--deep-limit ({}) must be in 1..={HARD_MAX_SHORTLIST}",
            args.deep_limit
        ));
    }
    if !args.threshold.is_finite() || !(0.0..=1.0).contains(&args.threshold) {
        return Err(format!(
            "--threshold ({}) must be finite in [0.0, 1.0]",
            args.threshold
        ));
    }
    Ok(goal)
}

fn session_is_usable(sess: &Stage0Session) -> bool {
    matches!(
        sess.state,
        GraphFreshnessState::UsableFresh { .. } | GraphFreshnessState::UsableWithDirtyOverlay { .. }
    )
}

fn build_delivery_refs(
    advisories: &[jev_locate::ValidatedMemoryAdvisory],
) -> Vec<DeliveredShardRef> {
    advisories
        .iter()
        .map(|adv| {
            let sig = framed_blake3_hex(&[
                (b"SHARD_SIG", adv.shard_id.as_bytes()),
                (b"STORE", adv.store_key.as_bytes()),
                (b"STMT", adv.statement.as_bytes()),
                (b"TRUST", adv.trust_raw.as_bytes()),
                (b"ANCHOR", adv.anchor_display.as_bytes()),
            ]);
            DeliveredShardRef {
                id: adv.shard_id.clone(),
                store_key: adv.store_key.clone(),
                state_sig: sig[..16].to_string(),
                conflict_partners: adv
                    .conflict_partners
                    .iter()
                    .map(|p| p.partner_id.clone())
                    .collect(),
            }
        })
        .collect()
}

fn commit_delivery_receipts(
    storage: &StorageManager,
    repo_root: &Path,
    refs: &[DeliveredShardRef],
    channel: &str,
    session_id: Option<&str>,
    platform: Option<&str>,
    explicit_epoch: Option<i64>,
) {
    let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    if refs.is_empty() {
        return;
    }
    let resolved_epoch = explicit_epoch.or_else(|| {
        let plat = jev_core::Platform::parse_lossy(platform.unwrap_or("unknown"));
        storage
            .open_cache_db(LockWaitBudget::DEFAULT_RECALL)
            .ok()
            .and_then(|cdb| read_compact_epoch(&cdb, plat, Some(sid)))
    });
    let _ = mark_shards_delivered(storage, repo_root, refs, Some(sid), platform, channel, resolved_epoch);
}

#[cfg(feature = "online")]
#[allow(clippy::too_many_arguments)]
fn execute_judge_for_locate<'s>(
    session: &'s Stage0Session,
    ranked: jev_locate::VerifiedRanked<'s>,
    storage: &StorageManager,
    rt: &LocateRuntimeOpts,
    no_jev: bool,
    deep_limit: usize,
) -> Result<jev_locate::VerifiedJudged<'s>, jev_locate::JudgeError> {
    if rt.offline || no_jev {
        return judge_verified(session, ranked, None, &JudgmentPolicy::DisabledOffline);
    }
    let timeout_ms = (rt.timeout_secs.clamp(0.1, 8.0) * 1000.0).round() as u64;
    let budget_limits =
        jev_client::BudgetLimits::load_from_env_and_config(&storage.paths.config_dir)
            .ok()
            .flatten();
    let cfg = jev_client::ClientConfig {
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
        validation_mode: jev_judgment::ValidationMode::Strict,
        estimated_request_nano_usd: jev_client::DEFAULT_LOCATE_ESTIMATED_REQUEST_NANO_USD,
    };
    let policy_file = storage.paths.config_dir.join("policy.json");
    let validator = session.live_identity_validator().ok();
    let client_res = jev_client::JevClient::new_lazy(cfg, storage.clone()).and_then(|c| {
        let mut built = c
            .with_policy_file(policy_file.clone())
            .with_strict_locate_budget_db(true)
            .with_require_repo_identity(true)
            .with_locate_seal_verifier(std::sync::Arc::new(|root, req| {
                jev_locate::verify_active_sealed_locate_dispatch(root, req)
            }))
            .with_aggregate_deadline_ms(jev_client::DEFAULT_LOCATE_AGGREGATE_DEADLINE_MS)?;
        if let Some(val) = validator {
            built = built.with_pre_attempt_hook(std::sync::Arc::new(move |_attempt| {
                val.revalidate().map_err(|reason| {
                    jev_judgment::JudgmentError::PolicyBlocked(format!(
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
    ranked: jev_locate::VerifiedRanked<'s>,
    _storage: &StorageManager,
    _rt: &LocateRuntimeOpts,
    _no_jev: bool,
    _deep_limit: usize,
) -> Result<jev_locate::VerifiedJudged<'s>, jev_locate::JudgeError> {
    judge_verified(session, ranked, None, &JudgmentPolicy::DisabledOffline)
}

fn cmd_locate(args: LocateArgs, rt: LocateRuntimeOpts) -> ExitCode {
    let json_mode = args.json;
    let goal = match validate_locate_flags(&args) {
        Ok(g) => g,
        Err(msg) => return emit_cli_error(json_mode, "BAD_REQUEST", &msg, ExitCode::BadRequest),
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
    let mut sess = evaluate_freshness_and_open(
        &canonical_repo,
        &storage.paths.graphs_dir,
        &FreshnessPolicy::default(),
    );
    if !session_is_usable(&sess) {
        if args.allow_build {
            if let Err(e) = GraphPublisher::publish_worktree(
                &canonical_repo,
                &storage.paths.graphs_dir,
                &PublishOptions::default(),
            ) {
                return emit_cli_error(
                    json_mode,
                    "GRAPH_BUILD_FAILED",
                    &format!("Graph build failed: {e}"),
                    ExitCode::BadRequest,
                );
            }
            sess = evaluate_freshness_and_open(
                &canonical_repo,
                &storage.paths.graphs_dir,
                &FreshnessPolicy::default(),
            );
        } else {
            return emit_cli_error(
                json_mode,
                "GRAPH_UNAVAILABLE",
                &format!(
                    "Graph view not fresh or missing ({:?}); pass --allow-build to publish into cache_dir.",
                    sess.state.kind()
                ),
                ExitCode::BadRequest,
            );
        }
    }
    if !session_is_usable(&sess) {
        return emit_cli_error(
            json_mode,
            "GRAPH_UNUSABLE",
            &format!("Graph view remains unusable after build: {:?}", sess.state.kind()),
            ExitCode::BadRequest,
        );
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
    let store_ctx = resolve_store_context(&canonical_repo);
    let mut l4_pol = L4Policy::l5_production_wal();
    if !args.include_memory {
        l4_pol.memory.include_preferences = false;
    }
    let l4_req = L4Request {
        store_key: store_ctx.store_key,
        memory_db_path: if args.include_memory {
            Some(storage.paths.state_db_file.clone())
        } else {
            None
        },
        memory_candidate_files: if args.include_memory {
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
    let delivery_refs = if args.include_memory {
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
        include_memory: args.include_memory,
    };

    let artifact_payload = json!({
        "schema_version": jev_locate::LOCATE_RESULT_SCHEMA_VERSION,
        "options": options_binding,
        "applicability": applicability,
        "shortlist": l4_res.shortlist,
        "execution_metrics": exec_metrics,
        "impact": l4_res.impact,
        "memory": l4_res.memory,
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
        schema_version: jev_locate::LOCATE_RESULT_SCHEMA_VERSION,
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
            schema_version: jev_locate::LOCATE_RESULT_SCHEMA_VERSION as i64,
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

    let rendered = if args.json {
        let out_obj = json!({
            "ok": true,
            "result_id": result_id,
            "short_id": &result_id[..12.min(result_id.len())],
            "schema_version": jev_locate::LOCATE_RESULT_SCHEMA_VERSION,
            "cache_persisted": cache_persisted,
            "threshold_recorded": args.threshold,
            "detail": args.detail.as_str(),
            "shortlist": l4_res.shortlist,
            "execution_metrics": exec_metrics,
            "impact": if args.detail == LocateDetail::Full { json!(l4_res.impact) } else { json!({"outgoing_count": l4_res.impact.outgoing_relations.len(), "incoming_count": l4_res.impact.incoming_relations.len()}) },
            "memory": l4_res.memory,
            "applicability": applicability,
            "created_at": created_at,
            "expires_at": expires_at,
        });
        format!("{}\n", serde_json::to_string_pretty(&out_obj).unwrap_or_default())
    } else {
        let mut lines = Vec::new();
        lines.push(format!(
            "LOCATE_OK | id={result_id} | cached={cache_persisted} | candidates={} | advisories={}",
            l4_res.shortlist.shortlist.len(),
            l4_res.memory.advisories.len()
        ));
        for (i, c) in l4_res.shortlist.shortlist.iter().enumerate() {
            lines.push(format!("  [{i}] {} ({:?})", c.rel_path, c.tier));
        }
        if args.detail == LocateDetail::Full {
            lines.push(format!(
                "  impact: outgoing={} incoming={}",
                l4_res.impact.outgoing_relations.len(),
                l4_res.impact.incoming_relations.len()
            ));
            for adv in &l4_res.memory.advisories {
                lines.push(format!("  memory[{}]: {}", adv.trust_raw, adv.statement));
            }
        }
        format!("{}\n", lines.join("\n"))
    };

    let stdout = std::io::stdout();
    let mut writer = BufWriter::new(stdout.lock());
    write_flush_and_maybe_commit(&mut writer, rendered.as_bytes(), || {
        if args.include_memory {
            commit_delivery_receipts(
                &storage,
                &canonical_repo,
                &delivery_refs,
                "locate",
                args.delivery_session.as_deref(),
                args.delivery_platform.as_deref(),
                args.delivery_epoch,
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
        lang_mask: jev_graph::scanner::enabled_implemented_langs_mask() as u64,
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
            let mut hits = Vec::new();
            if let Some(arr) = payload.pointer("/shortlist/shortlist").and_then(Value::as_array) {
                for item in arr {
                    let rp = item.get("rel_path").and_then(Value::as_str).unwrap_or("");
                    if rp.contains("test") || rp.contains("spec") {
                        hits.push(item.clone());
                    }
                }
            }
            json!({ "test_candidates": hits })
        }
        ExpandSection::Peers => {
            let mut peers = Vec::new();
            if let Some(arr) = payload.pointer("/shortlist/shortlist").and_then(Value::as_array) {
                for item in arr {
                    peers.push(json!({
                        "rel_path": item.get("rel_path"),
                        "community": item.get("community"),
                    }));
                }
            }
            json!({ "peers": peers })
        }
        ExpandSection::Memory => payload.get("memory").cloned().unwrap_or(Value::Null),
        ExpandSection::Full => payload.clone(),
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

    let is_current = drifted_fields.is_empty();
    if !is_current && !args.allow_stale {
        return emit_cli_error(
            json_mode,
            "STALE_RESULT",
            &format!(
                "STALE_RESULT: repository/graph/TTL drifted [{}]; re-run `jev locate` or pass --allow-stale",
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

    let stdout = std::io::stdout();
    let mut writer = BufWriter::new(stdout.lock());
    write_flush_and_maybe_commit(&mut writer, rendered.as_bytes(), || {
        // Delivery receipts commit ONLY when current (`!allow_stale` non-current) and `memory|full` requested
        if is_current
            && matches!(args.section, ExpandSection::Memory | ExpandSection::Full)
        {
            commit_delivery_receipts(
                &storage,
                &canonical_repo,
                &delivery_refs,
                "locate_expand",
                args.delivery_session.as_deref(),
                args.delivery_platform.as_deref(),
                args.delivery_epoch,
            );
        }
    })
}
