use clap::{Args, Subcommand};
use priornoesis_anchor::capsule::{
    format_drift_banner_with_knowledge, infer_default_pins, CURRENT_RENDER_VERSION,
};
use priornoesis_anchor::store::{
    claim_capsule_into_scope_v2, clear_capsule_and_shadow, list_capsules_authorized_with_diagnostics,
    load_capsule_by_id_authorized, load_meter, persist_validated_capsule_v2,
    resolve_anchor_lookup, AnchorLookupResult, CallerBoundary, ClaimOptions, ClaimOutcome,
    PersistOptions, StoredCapsuleRecord,
};
use priornoesis_anchor::transcript::{
    evaluate_generic_transcript_measurement, observe_live_transcript, scan_antigravity_transcript,
    TranscriptAvailability, TranscriptMeasurementState, TranscriptObservation, TranscriptParserKind,
};
use priornoesis_anchor::{AnchorError, MAX_EVICTED_ITEM_CHARS, SOFT_BLOAT_TOKEN_BUDGET};
use priornoesis_core::git::{git_snapshot, GitSnapshot};
use priornoesis_core::session::{resolve_session_identity, SessionIdentity};
use priornoesis_core::{estimate_tokens, now_unix_secs, AnchorScopeKind, ExitCode, Platform};
use priornoesis_graph::UnifiedSymbolResolver;
use priornoesis_judgment::DecisionBackend;
use priornoesis_storage::{LockWaitBudget, StorageManager};
use serde_json::json;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Args)]
pub struct AnchorArgs {
    #[command(subcommand)]
    pub cmd: AnchorCommands,
}

/// Online dispatch only: routes the retired `clear --distill` shape away from judgment-client setup.
#[cfg(feature = "online")]
pub fn is_decoupled_clear_distill(args: &AnchorArgs) -> bool {
    matches!(args.cmd, AnchorCommands::Clear { distill: true, .. })
}

#[derive(Subcommand)]
pub enum AnchorCommands {
    /// Validate, JEV-audit, and save a 5-slot Anchor Capsule
    Save {
        #[arg(short = 'i', long = "input")]
        input: Option<PathBuf>,
        #[arg(short = 'r', long = "repo")]
        repo: Option<PathBuf>,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        task: Option<String>,
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        handoff: bool,
        #[arg(long = "target-platform")]
        target_platform: Option<String>,
        #[arg(long = "target-session")]
        target_session: Option<String>,
        #[arg(long = "no-jev")]
        no_jev: bool,
        #[arg(long = "no-verify-pins")]
        no_verify_pins: bool,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        compact: bool,
    },
    /// Zero-friction 1-line CLI checkpoint (fast offline default; optional --audit)
    QuickSave {
        #[arg(short = 'r', long = "repo")]
        repo: Option<PathBuf>,
        #[arg(short = 'g', long = "goal")]
        goal: String,
        #[arg(short = 'c', long = "constraint")]
        constraint: Vec<String>,
        #[arg(short = 'p', long = "pin")]
        pin: Vec<String>,
        #[arg(short = 'd', long = "dead-end")]
        dead_end: Vec<String>,
        #[arg(long = "done")]
        done: Vec<String>,
        #[arg(short = 'n', long = "next")]
        next: Vec<String>,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        task: Option<String>,
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        handoff: bool,
        #[arg(long = "target-platform")]
        target_platform: Option<String>,
        #[arg(long = "target-session")]
        target_session: Option<String>,
        #[arg(long)]
        audit: bool,
        #[arg(long = "no-verify-pins")]
        no_verify_pins: bool,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        compact: bool,
    },
    /// Print the active Anchor Capsule for current scope or explicit --id
    Show {
        #[arg(short = 'r', long = "repo")]
        repo: Option<PathBuf>,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        task: Option<String>,
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        role: Option<String>,
        #[arg(long = "include-legacy")]
        include_legacy: bool,
        #[arg(long)]
        json: bool,
    },
    /// List saved Anchor Capsules accessible to caller boundary in durable state.sqlite (read-only)
    List {
        #[arg(short = 'r', long = "repo")]
        repo: Option<PathBuf>,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        task: Option<String>,
        #[arg(long)]
        role: Option<String>,
        #[arg(long = "include-legacy")]
        include_legacy: bool,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Explicitly claim a targeted handoff checkpoint into the current session's private scope
    Claim {
        id: String,
        #[arg(short = 'r', long = "repo")]
        repo: Option<PathBuf>,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        task: Option<String>,
        #[arg(long)]
        role: Option<String>,
        #[arg(long = "source-revision")]
        source_revision: Option<i64>,
        #[arg(long = "source-nonce")]
        source_nonce: Option<String>,
        #[arg(long)]
        replace: bool,
        #[arg(long)]
        compact: bool,
    },
    /// Show current bloat meter & anchor freshness
    Status {
        #[arg(short = 'r', long = "repo")]
        repo: Option<PathBuf>,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        task: Option<String>,
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        role: Option<String>,
    },
    /// Clear active Anchor Capsule when task is finished
    Clear {
        #[arg(short = 'r', long = "repo")]
        repo: Option<PathBuf>,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        task: Option<String>,
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        role: Option<String>,
        /// Retired combined flag (rejected non-destructively with DISTILL_CLEAR_DECOUPLED)
        #[arg(long)]
        distill: bool,
        /// Legacy option accepted only with --distill so decoupled rejection can guide callers
        #[arg(long)]
        evidence: Option<String>,
        /// Legacy option accepted only with --distill so decoupled rejection can guide callers
        #[arg(long = "no-jev")]
        no_jev: bool,
    },
    /// Summarize actual JEV/Locate/Anchor/Memory usage counts from local telemetry
    Telemetry {
        #[arg(short = 'r', long = "repo")]
        repo: Option<PathBuf>,
        #[arg(long = "since-hours", default_value_t = 0.0)]
        since_hours: f64,
        #[arg(long)]
        json: bool,
    },
}

fn resolve_ws(explicit_repo: Option<&PathBuf>) -> PathBuf {
    let raw = explicit_repo
        .map(|p| p.to_string_lossy().into_owned())
        .or_else(|| std::env::var("DEVIN_PROJECT_DIR").ok().filter(|s| !s.trim().is_empty()))
        .or_else(|| std::env::var("CLAUDE_PROJECT_DIR").ok().filter(|s| !s.trim().is_empty()))
        .or_else(|| std::env::var("CODEX_PROJECT_DIR").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| ".".to_string());
    let p = priornoesis_core::paths::expand_tilde(&raw);
    let mut canon = std::fs::canonicalize(&p).unwrap_or(p);
    if canon.is_file() {
        if let Some(par) = canon.parent() {
            canon = par.to_path_buf();
        }
    }
    priornoesis_core::git::find_nearest_git_root(&canon).unwrap_or(canon)
}

fn parse_strict_platform(raw: Option<&str>) -> Result<Option<Platform>, String> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let low = val.trim().to_ascii_lowercase();
    if low.is_empty() {
        return Ok(None);
    }
    match low.as_str() {
        "antigravity" | "claude" | "codex" | "devin" | "cli" => Ok(Some(Platform::parse_lossy(&low))),
        _ => Err(format!(
            "Unsupported platform '{val}'. Expected one of: antigravity, claude, codex, devin, cli."
        )),
    }
}

fn build_caller_boundary(snap: &GitSnapshot, ident: &SessionIdentity) -> CallerBoundary {
    CallerBoundary {
        platform: ident.platform,
        repo_root: snap.repo_root.clone(),
        worktree_id: snap.state_key.clone(),
        branch: (!snap.branch.is_empty()).then(|| snap.branch.clone()),
        session_id: ident.session_id.clone(),
        task_id: ident.task_id.clone(),
        role: ident.role.clone(),
        identity_conflict: ident.identity_conflict,
    }
}

fn anchor_err_code(err: &AnchorError, default_code: &str) -> &'static str {
    match err {
        AnchorError::Unauthorized(_) => "ACCESS_DENIED",
        AnchorError::LegacyRecoveryRestricted(_) => "LEGACY_RECOVERY_CLI_ONLY",
        AnchorError::DestinationExists(_) => "ANCHOR_DESTINATION_EXISTS",
        AnchorError::GenerationMismatch(_) => "ANCHOR_GENERATION_MISMATCH",
        AnchorError::NotFound(_) => "ANCHOR_NOT_FOUND",
        AnchorError::Ambiguous(_) => "AMBIGUOUS_ANCHOR",
        AnchorError::Unavailable(_) => "STATE_DB_UNAVAILABLE",
        AnchorError::ScopeCollision(_) => "ANCHOR_SCOPE_COLLISION",
        _ => match default_code {
            "ANCHOR_CLAIM_ERROR" => "ANCHOR_CLAIM_ERROR",
            _ => "ANCHOR_ERROR",
        },
    }
}

fn reject_identity_conflict(ident: &SessionIdentity) -> Option<ExitCode> {
    if !ident.identity_conflict {
        return None;
    }
    eprintln!(
        "{}",
        json!({
            "ok": false,
            "error_code": "IDENTITY_CONFLICT",
            "session_source": ident.session_source,
            "message": "Conflicting, nested, or malformed host/session identity; pass explicit --platform and --session (or scrub conflicting host env vars).",
        })
    );
    Some(ExitCode::BadRequest)
}

pub fn handle_anchor(args: AnchorArgs, backend: Option<&dyn DecisionBackend>) -> ExitCode {
    match args.cmd {
        AnchorCommands::Save {
            input,
            repo,
            platform,
            task,
            session,
            role,
            handoff,
            target_platform,
            target_session,
            no_jev,
            no_verify_pins,
            force,
            compact,
        } => {
            if let Err(msg) = parse_strict_platform(platform.as_deref()) {
                eprintln!("{}", json!({"ok": false, "error_code": "INVALID_PLATFORM", "message": msg}));
                return ExitCode::BadRequest;
            }
            let target_plat = match parse_strict_platform(target_platform.as_deref()) {
                Ok(tp) => tp,
                Err(msg) => {
                    eprintln!("{}", json!({"ok": false, "error_code": "INVALID_PLATFORM", "message": msg}));
                    return ExitCode::BadRequest;
                }
            };
            let raw = match input {
                Some(p) => std::fs::read_to_string(&p),
                None => {
                    let mut buf = String::new();
                    std::io::stdin().read_to_string(&mut buf).map(|_| buf)
                }
            };
            let payload: serde_json::Value = match raw.and_then(|s| {
                serde_json::from_str(&s).map_err(std::io::Error::other)
            }) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{}", json!({"ok": false, "error_code": "BAD_JSON", "message": e.to_string()}));
                    return ExitCode::BadRequest;
                }
            };
            let root = resolve_ws(repo.as_ref());
            let snap = git_snapshot(&root, true);
            let ident = resolve_session_identity(
                session.as_deref(),
                task.as_deref(),
                role.as_deref(),
                platform.as_deref(),
                None,
                Some(&root),
            );
            if let Some(code) = reject_identity_conflict(&ident) {
                return code;
            }
            let storage = StorageManager::new(Some(&root));
            let eff_b = if no_jev { None } else { backend };
            let resolver = UnifiedSymbolResolver::new();
            match persist_validated_capsule_v2(
                &storage,
                &root,
                &snap,
                &payload,
                ident.platform,
                ident.task_id.as_deref(),
                ident.session_id.as_deref(),
                ident.role.as_deref(),
                PersistOptions {
                    verify_pins: !no_verify_pins,
                    force,
                    handoff,
                    target_platform: target_plat,
                    target_session_id: target_session,
                    source_kind: "manual_json".to_string(),
                },
                eff_b,
                &resolver,
            ) {
                Ok(rec) => {
                    print_saved_receipt(&rec, compact);
                    ExitCode::Ok
                }
                Err(e) => {
                    eprintln!("{}", json!({"ok": false, "error_code": "ANCHOR_ERROR", "message": e.to_string()}));
                    ExitCode::BadRequest
                }
            }
        }
        AnchorCommands::QuickSave {
            repo,
            goal,
            constraint,
            pin,
            dead_end,
            done,
            next,
            platform,
            task,
            session,
            role,
            handoff,
            target_platform,
            target_session,
            audit,
            no_verify_pins,
            force,
            compact,
        } => {
            if let Err(msg) = parse_strict_platform(platform.as_deref()) {
                eprintln!("{}", json!({"ok": false, "error_code": "INVALID_PLATFORM", "message": msg}));
                return ExitCode::BadRequest;
            }
            let target_plat = match parse_strict_platform(target_platform.as_deref()) {
                Ok(tp) => tp,
                Err(msg) => {
                    eprintln!("{}", json!({"ok": false, "error_code": "INVALID_PLATFORM", "message": msg}));
                    return ExitCode::BadRequest;
                }
            };
            let root = resolve_ws(repo.as_ref());
            let snap = git_snapshot(&root, true);
            let ident = resolve_session_identity(
                session.as_deref(),
                task.as_deref(),
                role.as_deref(),
                platform.as_deref(),
                None,
                Some(&root),
            );
            if let Some(code) = reject_identity_conflict(&ident) {
                return code;
            }
            let pins: Vec<String> = {
                let p: Vec<String> = pin.into_iter().filter(|s| !s.trim().is_empty()).collect();
                if p.is_empty() {
                    infer_default_pins(&root, &snap)
                } else {
                    p
                }
            };
            // C6/D1: Use strictly neutral omitted-next-action text without invented waiting directives.
            let next_steps: Vec<String> = {
                let n: Vec<String> = next.into_iter().filter(|s| !s.trim().is_empty()).collect();
                if n.is_empty() {
                    vec!["Next action: unspecified".to_string()]
                } else {
                    n
                }
            };
            let evicted: Vec<String> = done
                .into_iter()
                .filter(|s| !s.trim().is_empty())
                .take(8)
                .map(|s| s.chars().take(MAX_EVICTED_ITEM_CHARS).collect())
                .collect();
            let payload = json!({
                "goal": goal,
                "user_constraints": constraint.into_iter().filter(|s| !s.trim().is_empty()).collect::<Vec<_>>(),
                "pinned_locations": pins.into_iter().take(10).collect::<Vec<_>>(),
                "dead_ends": dead_end.into_iter().filter(|s| !s.trim().is_empty()).take(6).collect::<Vec<_>>(),
                "completed_evicted": evicted,
                "next_steps": next_steps.into_iter().take(6).collect::<Vec<_>>(),
            });
            let storage = StorageManager::new(Some(&root));
            let eff_b = if audit { backend } else { None };
            let resolver = UnifiedSymbolResolver::new();
            match persist_validated_capsule_v2(
                &storage,
                &root,
                &snap,
                &payload,
                ident.platform,
                ident.task_id.as_deref(),
                ident.session_id.as_deref(),
                ident.role.as_deref(),
                PersistOptions {
                    verify_pins: !no_verify_pins,
                    force,
                    handoff,
                    target_platform: target_plat,
                    target_session_id: target_session,
                    source_kind: "manual_quick".to_string(),
                },
                eff_b,
                &resolver,
            ) {
                Ok(rec) => {
                    print_saved_receipt(&rec, compact);
                    ExitCode::Ok
                }
                Err(e) => {
                    eprintln!("{}", json!({"ok": false, "error_code": "ANCHOR_ERROR", "message": e.to_string()}));
                    ExitCode::BadRequest
                }
            }
        }
        AnchorCommands::Show {
            repo,
            id,
            platform,
            task,
            session,
            role,
            include_legacy,
            json: as_json,
        } => {
            if let Err(msg) = parse_strict_platform(platform.as_deref()) {
                eprintln!("{}", json!({"ok": false, "error_code": "INVALID_PLATFORM", "message": msg}));
                return ExitCode::BadRequest;
            }
            let root = resolve_ws(repo.as_ref());
            let snap = git_snapshot(&root, true);
            let ident = resolve_session_identity(
                session.as_deref(),
                task.as_deref(),
                role.as_deref(),
                platform.as_deref(),
                None,
                Some(&root),
            );
            let caller = build_caller_boundary(&snap, &ident);
            let storage = StorageManager::new(Some(&root));
            let sdb = match storage.open_state_db(LockWaitBudget::DEFAULT_RECALL) {
                Ok(db) => db,
                Err(e) => {
                    eprintln!(
                        "{}",
                        json!({
                            "ok": false,
                            "error_code": "STATE_DB_UNAVAILABLE",
                            "message": e.to_string()
                        })
                    );
                    return ExitCode::BadRequest;
                }
            };
            let lookup = if let Some(ref cid) = id {
                match load_capsule_by_id_authorized(&sdb, cid, &caller, include_legacy) {
                    Ok(res) => res,
                    Err(e) => {
                        let code = anchor_err_code(&e, "ANCHOR_ERROR");
                        eprintln!(
                            "{}",
                            json!({"ok": false, "error_code": code, "message": e.to_string()})
                        );
                        return ExitCode::BadRequest;
                    }
                }
            } else {
                resolve_anchor_lookup(
                    Ok(&sdb),
                    &root,
                    &snap,
                    ident.platform,
                    ident.task_id.as_deref(),
                    ident.session_id.as_deref(),
                    ident.role.as_deref(),
                    ident.identity_conflict,
                    false,
                    None,
                )
            };

            match lookup {
                AnchorLookupResult::UnavailableOrUnreadable { reason } => {
                    eprintln!(
                        "{}",
                        json!({
                            "ok": false,
                            "error_code": "STATE_DB_UNAVAILABLE",
                            "message": reason
                        })
                    );
                    ExitCode::BadRequest
                }
                AnchorLookupResult::Ambiguous {
                    ambiguous_repos,
                    reason,
                } => {
                    if as_json {
                        eprintln!(
                            "{}",
                            json!({
                                "ok": false,
                                "error_code": "AMBIGUOUS_ANCHOR",
                                "ambiguous": true,
                                "ambiguous_repos": ambiguous_repos,
                                "message": reason,
                            })
                        );
                    } else {
                        eprintln!(
                            "Ambiguous Anchor Capsules ({}); pass --repo <path> or --id <checkpoint_id> to disambiguate.",
                            if ambiguous_repos.is_empty() {
                                reason
                            } else {
                                ambiguous_repos.join(", ")
                            }
                        );
                    }
                    ExitCode::BadRequest
                }
                AnchorLookupResult::ConfirmedAbsent
                | AnchorLookupResult::Ineligible { record: None, .. } => {
                    if as_json {
                        println!(
                            "{}",
                            json!({
                                "ok": true,
                                "active": false,
                                "repo": root,
                                "branch": snap.branch,
                            })
                        );
                    } else {
                        println!(
                            "No active Anchor Capsule for {} ({}). Run `priornoesis anchor list --repo .` to inspect stored checkpoints.",
                            root.display(),
                            snap.branch
                        );
                    }
                    ExitCode::Ok
                }
                AnchorLookupResult::FoundEligible {
                    record,
                    compare_snap,
                    compare_dirty_known,
                }
                | AnchorLookupResult::Ineligible {
                    record: Some(record),
                    compare_snap,
                    compare_dirty_known,
                    ..
                } => {
                    let expired = !record.is_fresh_at(now_unix_secs());
                    let legacy_unresolved = record.scope_kind == AnchorScopeKind::LegacyUnresolved;
                    let safe_md = record.render_safe_markdown();
                    let drift = format_drift_banner_with_knowledge(
                        &record.git_snapshot,
                        record.snapshot_knowledge,
                        &compare_snap,
                        compare_dirty_known,
                    );
                    if as_json {
                        let stored_render_version = record.render_version;
                        let record_val = if legacy_unresolved {
                            legacy_show_record_json(&record, &safe_md, stored_render_version)
                        } else {
                            let mut sanitized_record = record.clone();
                            sanitized_record.rendered_markdown = safe_md.clone();
                            sanitized_record.render_version = CURRENT_RENDER_VERSION;
                            serde_json::to_value(&sanitized_record).unwrap_or_default()
                        };
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "ok": true,
                                "active": !expired && !legacy_unresolved,
                                "authority": "historical_non_authoritative",
                                "expired": expired,
                                "legacy_unresolved": legacy_unresolved,
                                "platform": if legacy_unresolved { "unverified" } else { record.platform.as_str() },
                                "stored_render_version": stored_render_version,
                                "checkpoint_id": record.checkpoint_id_or_key(),
                                "scope_kind": record.scope_kind.as_str(),
                                "snapshot_knowledge": record.snapshot_knowledge,
                                "audit_knowledge": record.audit_knowledge,
                                "historical_head_full_sha": record
                                    .snapshot_knowledge
                                    .head_full_sha_known
                                    .then_some(record.git_snapshot.head_full_sha.as_str()),
                                "drift": drift,
                                "rendered_markdown": safe_md,
                                "record": record_val,
                            }))
                            .unwrap_or_default()
                        );
                    } else {
                        println!("{safe_md}");
                        if expired {
                            println!("Status: expired (> 18h); read-only historical inspection.");
                        }
                        if !drift.is_empty() {
                            println!("{drift}");
                        }
                    }
                    ExitCode::Ok
                }
            }
        }
        AnchorCommands::List {
            repo,
            platform,
            session,
            task,
            role,
            include_legacy,
            all,
            json: as_json,
        } => {
            if let Err(msg) = parse_strict_platform(platform.as_deref()) {
                eprintln!("{}", json!({"ok": false, "error_code": "INVALID_PLATFORM", "message": msg}));
                return ExitCode::BadRequest;
            }
            let root = resolve_ws(repo.as_ref());
            let snap = git_snapshot(&root, false);
            let ident = resolve_session_identity(
                session.as_deref(),
                task.as_deref(),
                role.as_deref(),
                platform.as_deref(),
                None,
                Some(&root),
            );
            let caller = build_caller_boundary(&snap, &ident);
            let storage = StorageManager::new(Some(&root));
            let sdb = match storage.open_state_db(LockWaitBudget::DEFAULT_RECALL) {
                Ok(db) => db,
                Err(e) => {
                    eprintln!(
                        "{}",
                        json!({"ok": false, "error_code": "STATE_DB_UNAVAILABLE", "message": e.to_string()})
                    );
                    return ExitCode::BadRequest;
                }
            };
            match list_capsules_authorized_with_diagnostics(&sdb, &caller, all, include_legacy) {
                Ok(list_res) => {
                    let recs = list_res.records;
                    let unreadable = list_res.unreadable;
                    let now = now_unix_secs();
                    if as_json {
                        let items: Vec<_> = recs
                            .iter()
                            .map(|r| {
                                let age_min = ((now - r.saved_at) / 60.0 * 10.0).round() / 10.0;
                                let is_leg = r.scope_kind == AnchorScopeKind::LegacyUnresolved;
                                let handoff_nonce = (!is_leg && r.scope_kind == AnchorScopeKind::TargetedHandoff)
                                    .then_some(r.save_nonce.as_str());
                                json!({
                                    "checkpoint_id": r.checkpoint_id_or_key(),
                                    "scope_key": r.scope_key,
                                    "scope_kind": r.scope_kind.as_str(),
                                    "authority": "historical_non_authoritative",
                                    "platform": if is_leg { "unverified" } else { r.platform.as_str() },
                                    "session_id": if is_leg { None } else { r.session_id.as_deref() },
                                    "repo_root": r.repo_root,
                                    "branch": r.branch,
                                    "task_id": if is_leg { None } else { r.task_id.as_deref() },
                                    "role": if is_leg { None } else { r.role.as_deref() },
                                    "target_platform": if is_leg { None } else { r.target_platform.map(|p| p.as_str()) },
                                    "target_session_id": if is_leg { None } else { r.target_session_id.as_deref() },
                                    "claimed_from": if is_leg { None } else { r.claimed_from.as_deref() },
                                    "revision": r.revision,
                                    "save_nonce": handoff_nonce,
                                    "expired": !r.is_fresh_at(now),
                                    "age_min": age_min,
                                    "goal": r.capsule.goal,
                                })
                            })
                            .collect();
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "ok": true,
                                "count": items.len(),
                                "unreadable_count": unreadable.len(),
                                "capsules": items,
                                "unreadable": unreadable,
                            }))
                            .unwrap_or_default()
                        );
                    } else if recs.is_empty() && unreadable.is_empty() {
                        println!("No accessible Anchor Capsules found for caller boundary.");
                    } else {
                        for r in &recs {
                            let age_min = ((now - r.saved_at) / 60.0 * 10.0).round() / 10.0;
                            let is_leg = r.scope_kind == AnchorScopeKind::LegacyUnresolved;
                            let orig = if is_leg {
                                "unverified".to_string()
                            } else {
                                format!(
                                    "{}:{}",
                                    r.platform,
                                    r.session_id.as_deref().unwrap_or("unbound")
                                )
                            };
                            let gen_note = if !is_leg && r.scope_kind == AnchorScopeKind::TargetedHandoff {
                                format!(" | r{} | nonce={}", r.revision, r.save_nonce)
                            } else {
                                String::new()
                            };
                            println!(
                                "{} | {} | {} | br={} | task={} | role={}{} | expired={} ({}m) | {}",
                                r.checkpoint_id_or_key(),
                                r.scope_kind.as_str(),
                                orig,
                                r.branch.as_deref().unwrap_or("-"),
                                if is_leg { "-" } else { r.task_id.as_deref().unwrap_or("-") },
                                if is_leg { "-" } else { r.role.as_deref().unwrap_or("-") },
                                gen_note,
                                !r.is_fresh_at(now),
                                age_min,
                                r.capsule.goal
                            );
                        }
                        for u in &unreadable {
                            println!(
                                "UNREADABLE | {} | {} | saved_at={:.0} | {}",
                                u.checkpoint_id,
                                u.scope_kind.as_str(),
                                u.saved_at,
                                u.reason
                            );
                        }
                    }
                    ExitCode::Ok
                }
                Err(e) => {
                    let code = anchor_err_code(&e, "STATE_DB_UNAVAILABLE");
                    eprintln!(
                        "{}",
                        json!({"ok": false, "error_code": code, "message": e.to_string()})
                    );
                    ExitCode::BadRequest
                }
            }
        }
        AnchorCommands::Claim {
            id,
            repo,
            platform,
            session,
            task,
            role,
            source_revision,
            source_nonce,
            replace,
            compact,
        } => {
            if let Err(msg) = parse_strict_platform(platform.as_deref()) {
                eprintln!("{}", json!({"ok": false, "error_code": "INVALID_PLATFORM", "message": msg}));
                return ExitCode::BadRequest;
            }
            let root = resolve_ws(repo.as_ref());
            let snap = git_snapshot(&root, true);
            let ident = resolve_session_identity(
                session.as_deref(),
                task.as_deref(),
                role.as_deref(),
                platform.as_deref(),
                None,
                Some(&root),
            );
            if let Some(code) = reject_identity_conflict(&ident) {
                return code;
            }
            let Some(sid) = ident.session_id.as_deref() else {
                eprintln!(
                    "{}",
                    json!({
                        "ok": false,
                        "error_code": "SESSION_REQUIRED",
                        "message": "anchor claim requires a valid non-default session id (--session or active host session environment)."
                    })
                );
                return ExitCode::BadRequest;
            };
            let storage = StorageManager::new(Some(&root));
            let claim_opts = ClaimOptions {
                expected_source_revision: source_revision,
                expected_source_save_nonce: source_nonce,
                replace_existing: replace,
                expected_dest_revision: None,
                expected_dest_save_nonce: None,
            };
            match claim_capsule_into_scope_v2(
                &storage,
                &id,
                &snap,
                ident.platform,
                sid,
                ident.task_id.as_deref(),
                ident.role.as_deref(),
                &claim_opts,
            ) {
                Ok(res) => {
                    print_claimed_receipt(&res.record, res.outcome, compact);
                    if !compact {
                        println!("\n{}", res.record.render_safe_markdown());
                    }
                    ExitCode::Ok
                }
                Err(e) => {
                    let code = anchor_err_code(&e, "ANCHOR_CLAIM_ERROR");
                    eprintln!(
                        "{}",
                        json!({"ok": false, "error_code": code, "message": e.to_string()})
                    );
                    ExitCode::BadRequest
                }
            }
        }
        AnchorCommands::Status {
            repo,
            platform,
            task,
            session,
            role,
        } => {
            if let Err(msg) = parse_strict_platform(platform.as_deref()) {
                eprintln!("{}", json!({"ok": false, "error_code": "INVALID_PLATFORM", "message": msg}));
                return ExitCode::BadRequest;
            }
            let root = resolve_ws(repo.as_ref());
            let snap = git_snapshot(&root, true);
            let ident = resolve_session_identity(
                session.as_deref(),
                task.as_deref(),
                role.as_deref(),
                platform.as_deref(),
                None,
                Some(&root),
            );
            let storage = StorageManager::new(Some(&root));
            let sdb_res = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL);
            let sdb_err_msg = sdb_res.as_ref().err().map(|e| e.to_string());
            let sdb_lookup_arg = match sdb_res {
                Ok(ref db) => Ok(db),
                Err(_) => Err(sdb_err_msg.as_deref().unwrap_or("state.sqlite unavailable")),
            };
            let lookup = resolve_anchor_lookup(
                sdb_lookup_arg,
                &root,
                &snap,
                ident.platform,
                ident.task_id.as_deref(),
                ident.session_id.as_deref(),
                ident.role.as_deref(),
                ident.identity_conflict,
                false,
                None,
            );

            let (lookup_outcome, rec_opt, cmp_snap, cmp_dirty_known, meta_ambig, meta_repos, expired) =
                match lookup {
                    AnchorLookupResult::FoundEligible {
                        record,
                        compare_snap,
                        compare_dirty_known,
                    } => (
                        "FOUND_ELIGIBLE",
                        Some(record),
                        compare_snap,
                        compare_dirty_known,
                        false,
                        Vec::new(),
                        false,
                    ),
                    AnchorLookupResult::ConfirmedAbsent => (
                        "CONFIRMED_ABSENT",
                        None,
                        snap.clone(),
                        true,
                        false,
                        Vec::new(),
                        false,
                    ),
                    AnchorLookupResult::UnavailableOrUnreadable { ref reason } => {
                        // Preserve explicit DB/decode error visibility on status.
                        (
                            "UNAVAILABLE_OR_UNREADABLE",
                            None,
                            snap.clone(),
                            true,
                            false,
                            vec![reason.clone()],
                            false,
                        )
                    }
                    AnchorLookupResult::Ambiguous {
                        ambiguous_repos, ..
                    } => (
                        "AMBIGUOUS",
                        None,
                        snap.clone(),
                        true,
                        true,
                        ambiguous_repos,
                        false,
                    ),
                    AnchorLookupResult::Ineligible {
                        record,
                        compare_snap,
                        compare_dirty_known,
                        ..
                    } => {
                        let is_exp = record
                            .as_ref()
                            .map(|r| !r.is_fresh_at(now_unix_secs()))
                            .unwrap_or(false);
                        (
                            "INELIGIBLE",
                            record,
                            compare_snap,
                            compare_dirty_known,
                            false,
                            Vec::new(),
                            is_exp,
                        )
                    }
                };

            let mut meter = if ident.identity_conflict {
                Default::default()
            } else {
                match ident.session_id.as_deref() {
                    Some(sid) => storage
                        .open_cache_db(LockWaitBudget::DEFAULT_RECALL)
                        .map(|cdb| load_meter(&cdb, ident.platform, sid))
                        .unwrap_or_default(),
                    None => Default::default(),
                }
            };

            let t_obs = if ident.identity_conflict {
                TranscriptObservation::default()
            } else {
                observe_live_transcript(
                    ident.platform,
                    meter.transcript_path.as_deref(),
                    ident.session_id.as_deref(),
                )
            };
            let (
                compact_mode,
                metric_source,
                transcript_availability,
                measurement_state,
                provider_usage,
                growth_bytes,
                t_toks,
            ) = match t_obs.parser {
                TranscriptParserKind::AntigravityJsonl => {
                    let tp = t_obs.path.as_deref().unwrap_or("");
                    let sc = scan_antigravity_transcript(Path::new(tp), &mut meter);
                    if sc.availability != TranscriptAvailability::ContentReadable {
                        (
                            sc.compact_detection_mode,
                            sc.metric_source,
                            sc.availability.as_str(),
                            TranscriptMeasurementState::Unavailable.as_str(),
                            meter.provider_usage_tokens,
                            0,
                            0,
                        )
                    } else {
                        let toks = ((sc.post_compact_growth_bytes as f64) / 4.0).round() as i64;
                        let m_state = if sc.post_compact_growth_bytes == 0 {
                            TranscriptMeasurementState::KnownZeroGrowth
                        } else {
                            TranscriptMeasurementState::EstimatedNonzeroGrowth {
                                growth_bytes: sc.post_compact_growth_bytes,
                                est_tokens: toks,
                            }
                        };
                        (
                            sc.compact_detection_mode,
                            sc.metric_source,
                            sc.availability.as_str(),
                            m_state.as_str(),
                            sc.provider_usage_tokens,
                            sc.post_compact_growth_bytes,
                            toks,
                        )
                    }
                }
                TranscriptParserKind::GenericAppendOnlyBytes => {
                    let (m_state, growth, toks) =
                        evaluate_generic_transcript_measurement(&meter, &t_obs);
                    let cmode = if meter.lifecycle_tracked {
                        "lifecycle_hooks"
                    } else {
                        "heuristic"
                    };
                    let msrc = match m_state {
                        TranscriptMeasurementState::BaselineUnknown => "baseline_unknown",
                        TranscriptMeasurementState::Unavailable => "unavailable",
                        TranscriptMeasurementState::KnownZeroGrowth
                        | TranscriptMeasurementState::EstimatedNonzeroGrowth { .. } => {
                            "transcript_byte_estimate"
                        }
                    };
                    (
                        cmode,
                        msrc,
                        t_obs.availability.as_str(),
                        m_state.as_str(),
                        meter.provider_usage_tokens,
                        growth,
                        toks,
                    )
                }
                TranscriptParserKind::Unavailable => (
                    "unavailable",
                    "unavailable",
                    t_obs.availability.as_str(),
                    TranscriptMeasurementState::Unavailable.as_str(),
                    meter.provider_usage_tokens,
                    0,
                    0,
                ),
            };

            let acc = meter.accumulated_tool_tokens.max(t_toks);
            let state_db_available = lookup_outcome != "UNAVAILABLE_OR_UNREADABLE";
            let has_cap = lookup_outcome == "FOUND_ELIGIBLE";
            let drift = rec_opt
                .as_ref()
                .map(|r| {
                    format_drift_banner_with_knowledge(
                        &r.git_snapshot,
                        r.snapshot_knowledge,
                        &cmp_snap,
                        cmp_dirty_known,
                    )
                })
                .unwrap_or_default();
            let age_min = rec_opt
                .as_ref()
                .map(|r| ((now_unix_secs() - r.saved_at) / 60.0 * 10.0).round() / 10.0);
            let db_err_detail = if !state_db_available {
                sdb_err_msg.or_else(|| meta_repos.first().cloned())
            } else {
                None
            };

            let mut out = json!({
                "ok": state_db_available,
                "state_db_available": state_db_available,
                "state_db_error": db_err_detail,
                "lookup_outcome": lookup_outcome,
                "repo": root,
                "platform": rec_opt.as_ref().map(|r| r.platform.as_str()).unwrap_or(ident.platform.as_str()),
                "scope_kind": rec_opt.as_ref().map(|r| r.scope_kind.as_str()),
                "checkpoint_id": rec_opt.as_ref().map(|r| r.checkpoint_id_or_key()),
                "task_id": rec_opt.as_ref().and_then(|r| r.task_id.clone()).or(ident.task_id),
                "session_id": rec_opt.as_ref().and_then(|r| r.session_id.clone()).or(ident.session_id),
                "session_source": ident.session_source,
                "identity_conflict": ident.identity_conflict,
                "revision": rec_opt.as_ref().map(|r| r.revision).unwrap_or(0),
                "expired": expired,
                "branch": snap.branch,
                "head_sha": snap.head_sha,
                "dirty_count": snap.dirty_count,
                "has_anchor": has_cap,
                "git_drift": if drift.is_empty() { serde_json::Value::Null } else { json!(drift) },
                "anchor_tokens_est": rec_opt.as_ref().map(|r| estimate_tokens(&r.render_safe_markdown())).unwrap_or(0),
                "anchor_age_min": age_min,
                "compact_detection_mode": compact_mode,
                "metric_source": metric_source,
                "transcript_availability": transcript_availability,
                "measurement_state": measurement_state,
                "provider_usage_tokens": provider_usage,
                "post_compact_transcript_growth_bytes": growth_bytes,
                "post_compact_transcript_growth_est_tokens": t_toks,
                "accumulated_tool_tokens": acc,
                "tool_calls_since_anchor": meter.tool_calls,
                "soft_budget_tokens": SOFT_BLOAT_TOKEN_BUDGET,
                "recommend_phase_checkpoint": acc >= SOFT_BLOAT_TOKEN_BUDGET || !drift.is_empty(),
            });
            if meta_ambig {
                out["ambiguous_child_capsules"] = json!(meta_repos);
            }
            println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
            ExitCode::Ok
        }
        AnchorCommands::Clear {
            repo,
            platform,
            task,
            session,
            role,
            distill,
            evidence: _,
            no_jev: _,
        } => {
            if distill {
                eprintln!(
                    "{}",
                    json!({
                        "ok": false,
                        "cleared": false,
                        "error_code": "DISTILL_CLEAR_DECOUPLED",
                        "message": "Combined 'anchor clear --distill' is retired: Memory admission and Anchor clearing are separate operations. No Anchor capsule, shadow state, or Memory shards were modified. Record durable knowledge explicitly via 'priornoesis memory remember' or 'priornoesis memory distill --input <capsule.json>', then clear working state separately via 'priornoesis anchor clear --repo <path>'."
                    })
                );
                return ExitCode::BadRequest;
            }
            if let Err(msg) = parse_strict_platform(platform.as_deref()) {
                eprintln!("{}", json!({"ok": false, "error_code": "INVALID_PLATFORM", "message": msg}));
                return ExitCode::BadRequest;
            }
            let root = resolve_ws(repo.as_ref());
            let snap = git_snapshot(&root, true);
            let ident = resolve_session_identity(
                session.as_deref(),
                task.as_deref(),
                role.as_deref(),
                platform.as_deref(),
                None,
                Some(&root),
            );
            if let Some(code) = reject_identity_conflict(&ident) {
                return code;
            }
            let storage = StorageManager::new(Some(&root));
            match clear_capsule_and_shadow(
                &storage,
                &snap,
                ident.platform,
                ident.task_id.as_deref(),
                ident.session_id.as_deref(),
                ident.role.as_deref(),
            ) {
                Ok((cleared, _prev_opt)) => {
                    let out = json!({"ok": true, "cleared": cleared, "branch": snap.branch});
                    println!("{out}");
                    ExitCode::Ok
                }
                Err(e) => {
                    eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                    ExitCode::BadRequest
                }
            }
        }
        AnchorCommands::Telemetry {
            repo,
            since_hours,
            json: as_json,
        } => {
            let storage = StorageManager::new(repo.as_deref());
            let Ok(cdb) = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL) else {
                eprintln!("{}", json!({"ok": false, "error_code": "STORAGE_UNAVAILABLE"}));
                return ExitCode::BadRequest;
            };
            let mut filter_roots = Vec::new();
            let mut repo_filter_str = None;
            if let Some(ref r) = repo {
                let raw = std::fs::canonicalize(r).unwrap_or_else(|_| r.clone());
                let ws = resolve_ws(Some(r));
                filter_roots.push(raw.clone());
                if ws != raw {
                    filter_roots.push(ws.clone());
                }
                repo_filter_str = Some(ws.to_string_lossy().into_owned());
            }
            match cdb.query_telemetry(since_hours, &filter_roots, repo_filter_str) {
                Ok(sum) => {
                    if as_json {
                        println!("{}", serde_json::to_string_pretty(&sum).unwrap_or_default());
                    } else {
                        println!(
                            "[PriorNoesis Telemetry] total_events={}\n- jev:    {}\n- locate: {} (expand={}, full={})\n- anchor: {}\n- memory: {} (dedup_suppressed={})\n- context_est: tool_out~{} tok, hook_in~{} tok, silent_hooks={}",
                            sum.total_events,
                            sum.by_skill.get("jev").copied().unwrap_or(0),
                            sum.by_skill.get("locate").copied().unwrap_or(0),
                            sum.expand_calls,
                            sum.full_result_requests,
                            sum.by_skill.get("anchor").copied().unwrap_or(0),
                            sum.by_skill.get("memory").copied().unwrap_or(0),
                            sum.duplicate_recall_suppressed,
                            sum.tool_output_tokens_est,
                            sum.hook_injected_tokens_est,
                            sum.silent_hook_calls
                        );
                    }
                    ExitCode::Ok
                }
                Err(e) => {
                    eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                    ExitCode::BadRequest
                }
            }
        }
    }
}

fn legacy_show_record_json(
    record: &StoredCapsuleRecord,
    safe_md: &str,
    stored_render_version: i64,
) -> serde_json::Value {
    let sk = record.snapshot_knowledge;
    let ak = record.audit_knowledge;
    let snap = &record.git_snapshot;
    let aud = &record.jev_audit;
    json!({
        "scope_key": &record.scope_key,
        "checkpoint_id": (!record.checkpoint_id.trim().is_empty()).then_some(record.checkpoint_id.as_str()),
        "scope_kind": record.scope_kind.as_str(),
        "platform": "unverified",
        "repo_root": (!record.repo_root.trim().is_empty()).then_some(record.repo_root.as_str()),
        "worktree_id": (!record.worktree_id.trim().is_empty()).then_some(record.worktree_id.as_str()),
        "branch": sk.branch_known.then_some(record.branch.as_deref()).flatten(),
        "task_id": serde_json::Value::Null,
        "session_id": serde_json::Value::Null,
        "role": serde_json::Value::Null,
        "target_platform": serde_json::Value::Null,
        "target_session_id": serde_json::Value::Null,
        "claimed_from": serde_json::Value::Null,
        "save_nonce": serde_json::Value::Null,
        "handoff": false,
        "needs_reinject": false,
        "revision": record.revision,
        "reinject_epoch": record.reinject_epoch,
        "stored_render_version": stored_render_version,
        "render_version": CURRENT_RENDER_VERSION,
        "source_kind": &record.source_kind,
        "capsule": &record.capsule,
        "rendered_markdown": safe_md,
        "git_snapshot": {
            "repo_root": sk.repo_root_known.then_some(snap.repo_root.as_str()),
            "state_key": sk.state_key_known.then_some(snap.state_key.as_str()),
            "branch": sk.branch_known.then_some(snap.branch.as_str()),
            "head_sha": sk.head_sha_known.then_some(snap.head_sha.as_str()),
            "head_full_sha": sk.head_full_sha_known.then_some(snap.head_full_sha.as_str()),
            "dirty_count": sk.dirty_count_known.then_some(snap.dirty_count),
            "sub_repos": sk.sub_repos_known.then_some(&snap.sub_repos),
            "is_direct_git": sk.is_direct_git_known.then_some(snap.is_direct_git),
        },
        "jev_audit": {
            "status": ak.status_known.then_some(aud.status.as_str()),
            "ok": ak.ok_known.then_some(aud.ok),
            "verified": ak.verified_known.then_some(aud.verified),
            "failures": ak.failures_known.then_some(&aud.failures),
            "scores": ak.scores_known.then_some(&aud.scores),
            "cost_usd": ak.cost_usd_known.then_some(aud.cost_usd),
        },
        "injected_sessions": &record.injected_sessions,
        "saved_at": record.saved_at,
        "snapshot_knowledge": sk,
        "audit_knowledge": ak,
    })
}

fn print_saved_receipt(rec: &StoredCapsuleRecord, compact: bool) {
    print_receipt_inner(rec, None, compact);
}

fn print_claimed_receipt(rec: &StoredCapsuleRecord, outcome: ClaimOutcome, compact: bool) {
    print_receipt_inner(rec, Some(outcome), compact);
}

fn print_receipt_inner(
    rec: &StoredCapsuleRecord,
    claim_outcome: Option<ClaimOutcome>,
    compact: bool,
) {
    let tok_est = estimate_tokens(&rec.render_safe_markdown());
    let sha = if rec.git_snapshot.head_sha.is_empty() {
        "uncommitted"
    } else {
        &rec.git_snapshot.head_sha
    };
    if compact {
        let outcome_tag = match claim_outcome {
            Some(ClaimOutcome::Created) => " | claim=created",
            Some(ClaimOutcome::Replaced) => " | claim=replaced",
            Some(ClaimOutcome::AlreadyClaimedSameGeneration) => " | claim=already_claimed",
            None => "",
        };
        let gen_tag = if claim_outcome.is_none() && rec.scope_kind == AnchorScopeKind::TargetedHandoff {
            let tgt_p = rec.target_platform.map(|p| p.as_str()).unwrap_or("none");
            let tgt_s = rec.target_session_id.as_deref().unwrap_or("none");
            format!(" | nonce={} | target={}:{}", rec.save_nonce, tgt_p, tgt_s)
        } else {
            String::new()
        };
        println!(
            "ANCHOR_SAVED | id={} | {} | r{} | ~{} tokens | {}@{}{}{}",
            rec.checkpoint_id_or_key(),
            rec.scope_kind.as_str(),
            rec.revision,
            tok_est,
            rec.git_snapshot.branch,
            sha,
            gen_tag,
            outcome_tag
        );
        if !rec.jev_audit.ok {
            let fails: Vec<&str> = rec
                .jev_audit
                .failures
                .iter()
                .take(2)
                .map(|s| s.as_str())
                .collect();
            println!("WARN: audit_failed ({})", fails.join("; "));
        }
    } else {
        let mut obj = json!({
            "ok": true,
            "checkpoint_id": rec.checkpoint_id_or_key(),
            "scope_key": rec.scope_key,
            "scope_kind": rec.scope_kind.as_str(),
            "platform": rec.platform.as_str(),
            "save_nonce": rec.save_nonce,
            "source_kind": rec.source_kind,
            "revision": rec.revision,
            "task_id": rec.task_id,
            "session_id": rec.session_id,
            "role": rec.role,
            "target_platform": rec.target_platform.map(|p| p.as_str()),
            "target_session_id": rec.target_session_id,
            "claimed_from": rec.claimed_from,
            "handoff_ready": rec.handoff,
            "tokens_est": tok_est,
            "branch": rec.git_snapshot.branch,
            "head_sha": rec.git_snapshot.head_sha,
            "jev_audit": rec.jev_audit,
        });
        if let Some(co) = claim_outcome {
            obj["claim_outcome"] = json!(co);
        }
        println!("{obj}");
    }
}
