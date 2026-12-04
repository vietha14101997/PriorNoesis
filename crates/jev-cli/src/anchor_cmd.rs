use clap::{Args, Subcommand};
use jev_anchor::capsule::{format_drift_banner, infer_default_pins};
use jev_anchor::store::{
    claim_capsule_into_scope, clear_capsule_and_shadow, list_capsules, load_capsule_by_id_or_key,
    load_meter, persist_validated_capsule_v2, resolve_anchor_lookup, AnchorLookupResult,
    PersistOptions, StoredCapsuleRecord,
};
use jev_anchor::transcript::{
    detect_live_transcript_bytes, scan_antigravity_transcript, transcript_delta_tokens,
};
use jev_anchor::{MAX_EVICTED_ITEM_CHARS, SOFT_BLOAT_TOKEN_BUDGET};
use jev_core::git::git_snapshot;
use jev_core::session::resolve_session_identity;
use jev_core::{estimate_tokens, now_unix_secs, AnchorScopeKind, ExitCode, Platform};
use jev_graph::UnifiedSymbolResolver;
use jev_judgment::DecisionBackend;
use jev_memory::distill_capsule_with_resolver;
use jev_storage::{LockWaitBudget, StorageManager};
use serde_json::json;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Args)]
pub struct AnchorArgs {
    #[command(subcommand)]
    pub cmd: AnchorCommands,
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
        #[arg(long)]
        json: bool,
    },
    /// List saved Anchor Capsules in durable state.sqlite (read-only)
    List {
        #[arg(short = 'r', long = "repo")]
        repo: Option<PathBuf>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Explicitly claim a saved checkpoint into the current session's private scope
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
        #[arg(long)]
        distill: bool,
        #[arg(long)]
        evidence: Option<String>,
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
    let p = jev_core::paths::expand_tilde(&raw);
    let mut canon = std::fs::canonicalize(&p).unwrap_or(p);
    if canon.is_file() {
        if let Some(par) = canon.parent() {
            canon = par.to_path_buf();
        }
    }
    jev_core::git::find_nearest_git_root(&canon).unwrap_or(canon)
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
            let pins: Vec<String> = {
                let p: Vec<String> = pin.into_iter().filter(|s| !s.trim().is_empty()).collect();
                if p.is_empty() {
                    infer_default_pins(&root, &snap)
                } else {
                    p
                }
            };
            // D1: Do not invent an affirmative imperative next action when `--next` is omitted.
            let next_steps: Vec<String> = {
                let n: Vec<String> = next.into_iter().filter(|s| !s.trim().is_empty()).collect();
                if n.is_empty() {
                    vec!["Next action: unspecified (await current user direction)".to_string()]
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
                load_capsule_by_id_or_key(&sdb, cid)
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
                            "No active Anchor Capsule for {} ({}). Run `jev anchor list --repo .` to inspect stored checkpoints.",
                            root.display(),
                            snap.branch
                        );
                    }
                    ExitCode::Ok
                }
                AnchorLookupResult::FoundEligible {
                    record,
                    compare_snap,
                }
                | AnchorLookupResult::Ineligible {
                    record: Some(record),
                    compare_snap,
                    ..
                } => {
                    let expired = !record.is_fresh_at(now_unix_secs());
                    let legacy_unresolved = record.scope_kind == AnchorScopeKind::LegacyUnresolved;
                    let safe_md = record.render_safe_markdown();
                    let drift = format_drift_banner(&record.git_snapshot, &compare_snap);
                    if as_json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "ok": true,
                                "active": !expired && !legacy_unresolved,
                                "expired": expired,
                                "legacy_unresolved": legacy_unresolved,
                                "checkpoint_id": record.checkpoint_id_or_key(),
                                "scope_kind": record.scope_kind.as_str(),
                                "drift": drift,
                                "rendered_markdown": safe_md,
                                "record": record,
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
            all,
            json: as_json,
        } => {
            let root = resolve_ws(repo.as_ref());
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
            let filter_str = (!all).then(|| root.to_string_lossy().into_owned());
            match list_capsules(&sdb, filter_str.as_deref()) {
                Ok(recs) => {
                    let now = now_unix_secs();
                    if as_json {
                        let items: Vec<_> = recs
                            .iter()
                            .map(|r| {
                                let age_min = ((now - r.saved_at) / 60.0 * 10.0).round() / 10.0;
                                json!({
                                    "checkpoint_id": r.checkpoint_id_or_key(),
                                    "scope_key": r.scope_key,
                                    "scope_kind": r.scope_kind.as_str(),
                                    "platform": r.platform.as_str(),
                                    "session_id": r.session_id,
                                    "repo_root": r.repo_root,
                                    "branch": r.branch,
                                    "task_id": r.task_id,
                                    "role": r.role,
                                    "target_platform": r.target_platform.map(|p| p.as_str()),
                                    "target_session_id": r.target_session_id,
                                    "claimed_from": r.claimed_from,
                                    "revision": r.revision,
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
                                "capsules": items,
                            }))
                            .unwrap_or_default()
                        );
                    } else if recs.is_empty() {
                        println!("No saved Anchor Capsules found.");
                    } else {
                        for r in &recs {
                            let age_min = ((now - r.saved_at) / 60.0 * 10.0).round() / 10.0;
                            println!(
                                "{} | {} | {}:{} | br={} | task={} | role={} | expired={} ({}m) | {}",
                                r.checkpoint_id_or_key(),
                                r.scope_kind.as_str(),
                                r.platform,
                                r.session_id.as_deref().unwrap_or("unbound"),
                                r.branch.as_deref().unwrap_or("-"),
                                r.task_id.as_deref().unwrap_or("-"),
                                r.role.as_deref().unwrap_or("-"),
                                !r.is_fresh_at(now),
                                age_min,
                                r.capsule.goal
                            );
                        }
                    }
                    ExitCode::Ok
                }
                Err(e) => {
                    eprintln!(
                        "{}",
                        json!({"ok": false, "error_code": "STATE_DB_UNAVAILABLE", "message": e.to_string()})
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
            match claim_capsule_into_scope(
                &storage,
                &id,
                &snap,
                ident.platform,
                sid,
                ident.task_id.as_deref(),
                ident.role.as_deref(),
            ) {
                Ok(rec) => {
                    print_saved_receipt(&rec, compact);
                    if !compact {
                        println!("\n{}", rec.render_safe_markdown());
                    }
                    ExitCode::Ok
                }
                Err(e) => {
                    eprintln!(
                        "{}",
                        json!({"ok": false, "error_code": "ANCHOR_CLAIM_ERROR", "message": e.to_string()})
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

            let (lookup_outcome, rec_opt, cmp_snap, meta_ambig, meta_repos, expired) = match lookup {
                AnchorLookupResult::FoundEligible {
                    record,
                    compare_snap,
                } => (
                    "FOUND_ELIGIBLE",
                    Some(record),
                    compare_snap,
                    false,
                    Vec::new(),
                    false,
                ),
                AnchorLookupResult::ConfirmedAbsent => {
                    ("CONFIRMED_ABSENT", None, snap.clone(), false, Vec::new(), false)
                }
                AnchorLookupResult::UnavailableOrUnreadable { ref reason } => {
                    // Preserve explicit DB/decode error visibility on status.
                    (
                        "UNAVAILABLE_OR_UNREADABLE",
                        None,
                        snap.clone(),
                        false,
                        vec![reason.clone()],
                        false,
                    )
                }
                AnchorLookupResult::Ambiguous {
                    ambiguous_repos, ..
                } => ("AMBIGUOUS", None, snap.clone(), true, ambiguous_repos, false),
                AnchorLookupResult::Ineligible {
                    record,
                    compare_snap,
                    ..
                } => {
                    let is_exp = record
                        .as_ref()
                        .map(|r| !r.is_fresh_at(now_unix_secs()))
                        .unwrap_or(false);
                    ("INELIGIBLE", record, compare_snap, false, Vec::new(), is_exp)
                }
            };

            let sid = ident.session_id.as_deref().unwrap_or("default");
            let mut meter = storage
                .open_cache_db(LockWaitBudget::DEFAULT_RECALL)
                .map(|cdb| load_meter(&cdb, ident.platform, sid))
                .unwrap_or_default();

            let (t_path, t_bytes) =
                detect_live_transcript_bytes(None, ident.session_id.as_deref(), true);
            let (compact_mode, metric_source, provider_usage, growth_bytes, t_toks) =
                if let Some(ref tp) = t_path {
                    if tp.ends_with(".jsonl") && Path::new(tp).is_file() {
                        let sc = scan_antigravity_transcript(Path::new(tp), &mut meter);
                        let toks = ((sc.post_compact_growth_bytes as f64) / 4.0).round() as i64;
                        (
                            sc.compact_detection_mode,
                            sc.metric_source,
                            sc.provider_usage_tokens,
                            sc.post_compact_growth_bytes,
                            toks,
                        )
                    } else {
                        let toks = transcript_delta_tokens(&meter, Some(tp), t_bytes);
                        (
                            "heuristic",
                            "byte_heuristic",
                            None,
                            (toks * 4).max(0) as u64,
                            toks,
                        )
                    }
                } else {
                    ("unsupported", "byte_heuristic", None, 0, 0)
                };

            let acc = meter.accumulated_tool_tokens.max(t_toks);
            let state_db_available = lookup_outcome != "UNAVAILABLE_OR_UNREADABLE";
            let has_cap = lookup_outcome == "FOUND_ELIGIBLE";
            let drift = rec_opt
                .as_ref()
                .map(|r| format_drift_banner(&r.git_snapshot, &cmp_snap))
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
            evidence,
            no_jev,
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
            match clear_capsule_and_shadow(
                &storage,
                &snap,
                ident.platform,
                ident.task_id.as_deref(),
                ident.session_id.as_deref(),
                ident.role.as_deref(),
            ) {
                Ok((cleared, prev_opt)) => {
                    let mut distill_summary = None;
                    if distill {
                        if let Some(prev) = prev_opt {
                            let cap_val = serde_json::to_value(&prev.capsule).unwrap_or_default();
                            let ev = evidence
                                .filter(|s| !s.trim().is_empty())
                                .or_else(|| (!snap.head_sha.is_empty()).then(|| snap.head_sha.clone()))
                                .unwrap_or_else(|| "anchor_clear_distill".to_string());
                            let eff_b = if no_jev { None } else { backend };
                            let resolver = UnifiedSymbolResolver::new();
                            if let Ok(sum) = distill_capsule_with_resolver(
                                &storage, &root, &cap_val, &ev, eff_b, &resolver,
                            ) {
                                distill_summary = Some(sum);
                            }
                        }
                    }
                    let mut out = json!({"ok": true, "cleared": cleared, "branch": snap.branch});
                    if let Some(ds) = distill_summary {
                        out["distill"] = serde_json::to_value(ds).unwrap_or_default();
                    }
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
                            "[JEV Suite Telemetry] total_events={}\n- jev:    {}\n- locate: {} (expand={}, full={})\n- anchor: {}\n- memory: {} (dedup_suppressed={})\n- context_est: tool_out~{} tok, hook_in~{} tok, silent_hooks={}",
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

fn print_saved_receipt(rec: &StoredCapsuleRecord, compact: bool) {
    let tok_est = estimate_tokens(&rec.render_safe_markdown());
    let sha = if rec.git_snapshot.head_sha.is_empty() {
        "uncommitted"
    } else {
        &rec.git_snapshot.head_sha
    };
    if compact {
        println!(
            "ANCHOR_SAVED | id={} | {} | r{} | ~{} tokens | {}@{}",
            rec.checkpoint_id_or_key(),
            rec.scope_kind.as_str(),
            rec.revision,
            tok_est,
            rec.git_snapshot.branch,
            sha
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
        println!(
            "{}",
            json!({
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
            })
        );
    }
}
