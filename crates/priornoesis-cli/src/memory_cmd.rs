use clap::{Args, Subcommand};
use priornoesis_core::ExitCode;
use priornoesis_graph::UnifiedSymbolResolver;
use priornoesis_judgment::DecisionBackend;
use priornoesis_memory::maintenance::{
    doctor_relocations_with_resolver, export_shards, forget_shard_detailed,
    import_shards_detailed_with_resolver, list_shards_with_applicability_with_resolver,
    parse_import_jsonl, prune_shards_with_resolver, purge_shards_scoped,
    status_summary_with_resolver, upgrade_legacy_anchors, ForgetOutcome, PurgeScope,
};
use priornoesis_memory::recall::{format_anchor_display, recall_shards_with_resolver, RecallQuery};
use priornoesis_memory::store::{upsert_memory_shard_with_resolver, UpsertRequest};
use priornoesis_memory::write_gate::normalize_anchor_file;
use priornoesis_memory::{
    distill_capsule_with_provenance_and_resolver, DistillWrapperProvenance, ShardApplicability,
    ShardKind, ShardScope,
};
use priornoesis_storage::StorageManager;
use priornoesis_symbol::clean_symbol_name;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

#[derive(Args)]
pub struct MemoryArgs {
    #[command(subcommand)]
    pub cmd: MemoryCommands,
}

#[derive(Subcommand)]
pub enum MemoryCommands {
    /// Save, idempotently match, or supersede a long-term MemoryShard (ordinary writes store TENTATIVE)
    Remember {
        #[arg(short = 'r', long = "repo", default_value = ".")]
        repo: PathBuf,
        #[arg(short = 'k', long = "kind")]
        kind: String,
        #[arg(short = 's', long = "statement")]
        statement: String,
        #[arg(short = 'f', long = "file")]
        file: Vec<String>,
        #[arg(short = 'y', long = "symbol")]
        symbol: Vec<String>,
        #[arg(short = 'e', long = "evidence", default_value = "user_explicit")]
        evidence: String,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long = "supersedes")]
        supersedes: Vec<String>,
        #[arg(long = "owner-confirmed")]
        owner_confirmed: bool,
        #[arg(long = "no-jev")]
        no_jev: bool,
        #[arg(long)]
        compact: bool,
    },
    /// Distill candidate durable items from an Anchor Capsule JSON file (requires semantic selection; withholds unverified candidates when offline/blocked)
    Distill {
        #[arg(short = 'r', long = "repo", default_value = ".")]
        repo: PathBuf,
        #[arg(short = 'i', long = "input")]
        input: PathBuf,
        #[arg(short = 'e', long = "evidence", default_value = "manual_distill")]
        evidence: String,
        #[arg(long = "no-jev")]
        no_jev: bool,
        #[arg(long)]
        compact: bool,
    },
    /// Query active MemoryShards by file/symbol/goal
    Recall {
        #[arg(short = 'r', long = "repo", default_value = ".")]
        repo: PathBuf,
        #[arg(short = 'f', long = "file")]
        file: Vec<String>,
        #[arg(short = 'y', long = "symbol")]
        symbol: Vec<String>,
        #[arg(short = 'g', long = "goal", default_value = "")]
        goal: String,
        #[arg(long = "include-preferences")]
        include_preferences: bool,
        #[arg(long, default_value_t = 5)]
        top: usize,
        #[arg(long)]
        json: bool,
    },
    /// List shards for the current repository
    List {
        #[arg(short = 'r', long = "repo", default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show Memory Sidecar store stats and code-drift counts
    Status {
        #[arg(short = 'r', long = "repo", default_value = ".")]
        repo: PathBuf,
    },
    /// Mark an existing shard ID in the resolved namespace as forgotten (soft delete; rejects blank/missing/foreign IDs)
    Forget {
        #[arg(short = 'r', long = "repo", default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        id: String,
    },
    /// Hard-delete shards from state.sqlite (requires explicit --id ID or --all; optional --secure)
    Purge {
        #[arg(short = 'r', long = "repo", default_value = ".")]
        repo: PathBuf,
        /// Hard-delete a single shard ID in the resolved repository namespace (mutually exclusive with --all)
        #[arg(long)]
        id: Option<String>,
        /// Explicitly hard-delete all shards in the resolved repository namespace (mutually exclusive with --id)
        #[arg(long)]
        all: bool,
        /// Best-effort SQLite secure_delete + WAL TRUNCATE + VACUUM (does not imply scope or guarantee SSD/backup erasure)
        #[arg(long)]
        secure: bool,
    },
    /// Archive active shards whose target files are absent or (for non-OWNER_PREFERENCE kinds) decayed past threshold
    Prune {
        #[arg(short = 'r', long = "repo", default_value = ".")]
        repo: PathBuf,
    },
    /// Export shards to JSONL for portable interchange (not a full backup/restore)
    Export {
        #[arg(short = 'r', long = "repo", default_value = ".")]
        repo: PathBuf,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
        #[arg(long)]
        all: bool,
    },
    /// Atomically import shards from JSONL (validates admission rules, rejects malformed lines, stores TENTATIVE)
    Import {
        #[arg(short = 'r', long = "repo", default_value = ".")]
        repo: PathBuf,
        #[arg(short = 'i', long = "input")]
        input: PathBuf,
    },
    /// Scan for relocation candidates for missing anchored files
    Doctor {
        #[arg(short = 'r', long = "repo", default_value = ".")]
        repo: PathBuf,
    },
    /// Upgrade legacy anchors to AST-v2 on verified source buffers while preserving AnchorId
    UpgradeAnchors {
        #[arg(short = 'r', long = "repo", default_value = ".")]
        repo: PathBuf,
        #[arg(long = "allow-python-bridge")]
        allow_python_bridge: bool,
    },
}

pub fn handle_memory(
    args: MemoryArgs,
    backend: Option<&dyn DecisionBackend>,
) -> ExitCode {
    match args.cmd {
        MemoryCommands::Remember {
            repo,
            kind,
            statement,
            file,
            symbol,
            evidence,
            scope,
            supersedes,
            owner_confirmed,
            no_jev,
            compact,
        } => {
            let parsed_kind = match ShardKind::parse_strict(&kind) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("{}", json!({"ok": false, "error_code": "INVALID_SHARD", "message": e.to_string()}));
                    return ExitCode::BadRequest;
                }
            };
            let parsed_scope = match scope {
                Some(ref s) => match ShardScope::parse_strict(s) {
                    Ok(sc) => Some(sc),
                    Err(e) => {
                        eprintln!("{}", json!({"ok": false, "error_code": "INVALID_SHARD", "message": e.to_string()}));
                        return ExitCode::BadRequest;
                    }
                },
                None => None,
            };
            let mut anchors_raw = Vec::new();
            for (idx, f) in file.iter().enumerate() {
                let sym = symbol
                    .get(idx)
                    .or_else(|| (symbol.len() == 1).then(|| &symbol[0]))
                    .cloned();
                anchors_raw.push((f.clone(), sym));
            }
            let storage = StorageManager::new(Some(&repo));
            let req = UpsertRequest {
                repo_root: repo,
                kind: parsed_kind,
                statement,
                anchors_raw,
                evidence: Some(evidence),
                explicit_supersedes: supersedes,
                scope: parsed_scope,
                owner_confirmed,
                trust_override: None,
                skip_durability_gate: false,
            };
            let eff_backend = if no_jev { None } else { backend };
            let resolver = UnifiedSymbolResolver::new();
            match upsert_memory_shard_with_resolver(&storage, &req, eff_backend, &resolver) {
                Ok(res) => {
                    if compact {
                        let sup_s = if res.superseded_ids.is_empty() {
                            String::new()
                        } else {
                            format!(" | superseded={}", res.superseded_ids.join(","))
                        };
                        println!(
                            "MEMORY_SAVED | {} | {} | {} | trust={}{sup_s}",
                            res.action,
                            res.shard.id,
                            res.shard.kind.as_str(),
                            res.shard.trust.as_str()
                        );
                        if owner_confirmed && res.shard.trust != priornoesis_memory::TrustTier::OwnerConfirmed {
                            println!(
                                "NOTE: --owner-confirmed recorded unverified flag only (trust=TENTATIVE; owner_provenance=false)"
                            );
                        }
                        if !res.conflicts_with.is_empty() {
                            println!(
                                "WARN: UNRESOLVED_CONFLICT with {} (both kept active)",
                                res.conflicts_with.join(",")
                            );
                        }
                    } else {
                        println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                    }
                    ExitCode::Ok
                }
                Err(e) => {
                    eprintln!("{}", json!({"ok": false, "error_code": "INVALID_SHARD", "message": e.to_string()}));
                    ExitCode::BadRequest
                }
            }
        }
        MemoryCommands::Distill {
            repo,
            input,
            evidence,
            no_jev,
            compact,
        } => {
            let raw = match std::fs::read_to_string(&input) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!(
                        "{}",
                        json!({"ok": false, "error_code": "INVALID_DISTILL_INPUT", "message": e.to_string()})
                    );
                    return ExitCode::BadRequest;
                }
            };
            if raw.trim().is_empty() {
                eprintln!(
                    "{}",
                    json!({"ok": false, "error_code": "INVALID_DISTILL_INPUT", "message": "Distill input file is empty."})
                );
                return ExitCode::BadRequest;
            }
            let parsed: serde_json::Value = match serde_json::from_str(&raw) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!(
                        "{}",
                        json!({"ok": false, "error_code": "INVALID_DISTILL_INPUT", "message": format!("Malformed JSON in distill input: {e}")})
                    );
                    return ExitCode::BadRequest;
                }
            };
            let Some(top_obj) = parsed.as_object() else {
                eprintln!(
                    "{}",
                    json!({"ok": false, "error_code": "INVALID_DISTILL_INPUT", "message": "Distill input must be a JSON object."})
                );
                return ExitCode::BadRequest;
            };
            let cap = match top_obj.get("capsule") {
                Some(v) if !v.is_null() => {
                    if !v.is_object() {
                        eprintln!(
                            "{}",
                            json!({"ok": false, "error_code": "INVALID_DISTILL_INPUT", "message": "Field 'capsule' must be a JSON object."})
                        );
                        return ExitCode::BadRequest;
                    }
                    v
                }
                _ => &parsed,
            };
            let wrapper_prov = if top_obj.get("capsule").is_some_and(|v| !v.is_null()) {
                Some(DistillWrapperProvenance {
                    checkpoint_id: top_obj
                        .get("checkpoint_id")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string),
                    save_nonce: top_obj
                        .get("save_nonce")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string),
                })
            } else {
                None
            };
            let storage = StorageManager::new(Some(&repo));
            let eff_backend = if no_jev { None } else { backend };
            let resolver = UnifiedSymbolResolver::new();
            match distill_capsule_with_provenance_and_resolver(
                &storage,
                &repo,
                cap,
                &evidence,
                eff_backend,
                &resolver,
                wrapper_prov.as_ref(),
            ) {
                Ok(summary) => {
                    if summary.withheld > 0 {
                        let (code, exit) = match summary.status.as_str() {
                            "withheld_policy_blocked" => {
                                ("DISTILL_WITHHELD_POLICY_BLOCKED", ExitCode::PolicyBlocked)
                            }
                            "withheld_offline" => {
                                ("DISTILL_WITHHELD_UNAVAILABLE", ExitCode::BadRequest)
                            }
                            "withheld_judgment_failed" => {
                                ("DISTILL_WITHHELD_JUDGMENT_FAILED", ExitCode::TransientError)
                            }
                            _ => ("DISTILL_WITHHELD_INVALID_JUDGMENT", ExitCode::TransientError),
                        };
                        if compact {
                            eprintln!(
                                "MEMORY_DISTILL_WITHHELD | withheld={} evaluated={} saved=0 | status={} | reason={}",
                                summary.withheld,
                                summary.evaluated,
                                summary.status,
                                summary.withheld_reason.as_deref().unwrap_or("unspecified")
                            );
                        } else {
                            eprintln!(
                                "{}",
                                serde_json::to_string_pretty(&json!({
                                    "ok": false,
                                    "admitted": false,
                                    "error_code": code,
                                    "message": "Extracted candidates were withheld because valid semantic selection was unavailable; use 'priornoesis memory remember' for explicit offline admission.",
                                    "summary": summary,
                                }))
                                .unwrap_or_default()
                            );
                        }
                        exit
                    } else if summary.failed > 0 {
                        let partial = (summary.saved + summary.duplicate_idempotent + summary.corroborated) > 0;
                        let code = if partial {
                            "DISTILL_PARTIAL_FAILURE"
                        } else {
                            "DISTILL_ADMISSION_FAILED"
                        };
                        if compact {
                            eprintln!(
                                "MEMORY_DISTILL_FAILED | saved={} duplicate_idempotent={} failed={} evaluated={} | status={}",
                                summary.saved,
                                summary.duplicate_idempotent,
                                summary.failed,
                                summary.evaluated,
                                summary.status
                            );
                        } else {
                            eprintln!(
                                "{}",
                                serde_json::to_string_pretty(&json!({
                                    "ok": false,
                                    "admitted": partial,
                                    "partial": partial,
                                    "error_code": code,
                                    "message": "One or more semantically selected candidates failed deterministic admission or persistence.",
                                    "summary": summary,
                                }))
                                .unwrap_or_default()
                            );
                        }
                        ExitCode::BadRequest
                    } else if summary.status == "empty" {
                        if compact {
                            println!("MEMORY_DISTILL_EMPTY | evaluated=0 saved=0 | status=empty");
                        } else {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&json!({
                                    "ok": true,
                                    "admitted": false,
                                    "summary": summary,
                                }))
                                .unwrap_or_default()
                            );
                        }
                        ExitCode::Ok
                    } else if summary.status == "jev_rejected_all" {
                        if compact {
                            println!(
                                "MEMORY_DISTILL_REJECTED | evaluated={} selected=0 rejected={} saved=0 | status=jev_rejected_all",
                                summary.evaluated, summary.rejected
                            );
                        } else {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&json!({
                                    "ok": true,
                                    "admitted": false,
                                    "summary": summary,
                                }))
                                .unwrap_or_default()
                            );
                        }
                        ExitCode::Ok
                    } else if summary.status == "skipped_forgotten_replay" {
                        if compact {
                            println!(
                                "MEMORY_DISTILL_REPLAY_SKIPPED | skipped_forgotten_replay={} evaluated={} saved=0 | status=skipped_forgotten_replay",
                                summary.skipped_forgotten_replay, summary.evaluated
                            );
                        } else {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&json!({
                                    "ok": true,
                                    "admitted": false,
                                    "summary": summary,
                                }))
                                .unwrap_or_default()
                            );
                        }
                        ExitCode::Ok
                    } else {
                        if compact {
                            let mut replay_suffix = if summary.skipped_forgotten_replay > 0 {
                                format!(" skipped_forgotten_replay={}", summary.skipped_forgotten_replay)
                            } else {
                                String::new()
                            };
                            if summary.forgotten_replay_history_truncated {
                                replay_suffix.push_str(" forgotten_replay_history_truncated=true");
                            }
                            println!(
                                "MEMORY_DISTILLED | saved={} duplicate_idempotent={} corroborated={} rejected={} evaluated={}{} | status={}",
                                summary.saved,
                                summary.duplicate_idempotent,
                                summary.corroborated,
                                summary.rejected,
                                summary.evaluated,
                                replay_suffix,
                                summary.status
                            );
                        } else {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&json!({
                                    "ok": true,
                                    "admitted": (summary.saved + summary.duplicate_idempotent + summary.corroborated) > 0,
                                    "summary": summary,
                                }))
                                .unwrap_or_default()
                            );
                        }
                        ExitCode::Ok
                    }
                }
                Err(priornoesis_memory::MemoryError::InvalidInput(msg)) => {
                    eprintln!(
                        "{}",
                        json!({"ok": false, "error_code": "INVALID_DISTILL_INPUT", "message": msg})
                    );
                    ExitCode::BadRequest
                }
                Err(e) => {
                    eprintln!(
                        "{}",
                        json!({"ok": false, "error_code": "BAD_REQUEST", "message": e.to_string()})
                    );
                    ExitCode::BadRequest
                }
            }
        }
        MemoryCommands::Recall {
            repo,
            file,
            symbol,
            goal,
            include_preferences,
            top,
            json: as_json,
        } => {
            let syms_set: HashSet<String> = symbol
                .iter()
                .map(|s| {
                    clean_symbol_name(Some(s))
                        .rsplit('.')
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                })
                .filter(|s| !s.is_empty())
                .collect();
            let mut prim_map = HashMap::new();
            for f in &file {
                let (_, rel_f, _) = normalize_anchor_file(&repo, f);
                prim_map.insert(rel_f, syms_set.clone());
            }
            let inc_prefs = include_preferences || prim_map.is_empty();
            let storage = StorageManager::new(Some(&repo));
            let q = RecallQuery {
                repo_root: repo,
                primary_files: prim_map,
                goal_text: goal,
                include_preferences: inc_prefs,
                limit: top,
                ..Default::default()
            };
            let resolver = UnifiedSymbolResolver::new();
            match recall_shards_with_resolver(&storage, &q, &resolver) {
                Ok(items) => {
                    if as_json {
                        println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "shards": items})).unwrap_or_default());
                    } else if items.is_empty() {
                        println!("No matching active MemoryShards.");
                    } else {
                        for (idx, it) in items.iter().enumerate() {
                            println!(
                                "{}. [{}] `{}` {} (`{}`): {}",
                                idx + 1,
                                it.id,
                                it.kind.as_str(),
                                it.verification_tag,
                                it.anchor_display,
                                it.statement
                            );
                        }
                    }
                    ExitCode::Ok
                }
                Err(e) => {
                    eprintln!("{}", json!({"ok": false, "error_code": "BAD_REQUEST", "message": e.to_string()}));
                    ExitCode::BadRequest
                }
            }
        }
        MemoryCommands::List { repo, all, json: as_json } => {
            let storage = StorageManager::new(Some(&repo));
            let resolver = UnifiedSymbolResolver::new();
            match list_shards_with_applicability_with_resolver(&storage, &repo, all, &resolver) {
                Ok(items) => {
                    if as_json {
                        let out: Vec<_> = items
                            .into_iter()
                            .map(|(s, st, tag, app)| {
                                json!({
                                    "shard": s,
                                    "verification_state": st,
                                    "verification_tag": tag,
                                    "applicability": app.as_str(),
                                })
                            })
                            .collect();
                        println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "shards": out})).unwrap_or_default());
                    } else {
                        println!("# Memory Sidecar ({} shards)", items.len());
                        for (s, _, tag, app) in items {
                            let app_tag = if app != ShardApplicability::Applicable {
                                format!(" [applicability={}]", app.as_str())
                            } else {
                                String::new()
                            };
                            println!(
                                "- `{}` [{}] `{}` {}{} ({}): {}",
                                s.id,
                                s.status.as_str(),
                                s.kind.as_str(),
                                tag,
                                app_tag,
                                format_anchor_display(&s),
                                s.statement
                            );
                        }
                    }
                    ExitCode::Ok
                }
                Err(e) => {
                    eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                    ExitCode::BadRequest
                }
            }
        }
        MemoryCommands::Status { repo } => {
            let storage = StorageManager::new(Some(&repo));
            let resolver = UnifiedSymbolResolver::new();
            match status_summary_with_resolver(&storage, &repo, &resolver) {
                Ok(st) => {
                    println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                    ExitCode::Ok
                }
                Err(e) => {
                    eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                    ExitCode::BadRequest
                }
            }
        }
        MemoryCommands::Forget { repo, id } => {
            let trimmed = id.trim();
            if trimmed.is_empty() {
                eprintln!(
                    "{}",
                    json!({
                        "ok": false,
                        "error_code": "INVALID_SHARD_ID",
                        "message": "forget --id requires a non-empty shard ID"
                    })
                );
                return ExitCode::BadRequest;
            }
            let storage = StorageManager::new(Some(&repo));
            match forget_shard_detailed(&storage, &repo, trimmed) {
                Ok(rep) => match rep.outcome {
                    ForgetOutcome::Forgotten => {
                        println!(
                            "{}",
                            json!({
                                "ok": true,
                                "id": rep.id,
                                "forgotten": true,
                                "outcome": "forgotten",
                                "previous_status": rep.previous_status.map(|s| s.as_str()),
                                "current_status": "forgotten"
                            })
                        );
                        ExitCode::Ok
                    }
                    ForgetOutcome::AlreadyForgotten => {
                        println!(
                            "{}",
                            json!({
                                "ok": true,
                                "id": rep.id,
                                "forgotten": false,
                                "outcome": "already_forgotten",
                                "previous_status": "forgotten",
                                "current_status": "forgotten"
                            })
                        );
                        ExitCode::Ok
                    }
                    ForgetOutcome::NotFoundInNamespace => {
                        eprintln!(
                            "{}",
                            json!({
                                "ok": false,
                                "error_code": "SHARD_NOT_FOUND",
                                "id": rep.id,
                                "forgotten": false,
                                "outcome": "not_found_in_namespace",
                                "message": "Shard ID not found in resolved repository namespace"
                            })
                        );
                        ExitCode::BadRequest
                    }
                },
                Err(e) => {
                    eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                    ExitCode::BadRequest
                }
            }
        }
        MemoryCommands::Purge {
            repo,
            id,
            all,
            secure,
        } => {
            let single_id_owned: Option<String> = match (id, all) {
                (Some(_), true) => {
                    eprintln!(
                        "{}",
                        json!({
                            "ok": false,
                            "error_code": "INVALID_PURGE_SCOPE",
                            "message": "Conflicting purge scope: specify either --id <ID> or --all, not both."
                        })
                    );
                    return ExitCode::BadRequest;
                }
                (None, false) => {
                    eprintln!(
                        "{}",
                        json!({
                            "ok": false,
                            "error_code": "INVALID_PURGE_SCOPE",
                            "message": "Missing explicit purge scope: specify --id <ID> for a single shard or --all for the resolved namespace (--secure does not imply deletion scope)."
                        })
                    );
                    return ExitCode::BadRequest;
                }
                (Some(raw), false) => {
                    let trimmed = raw.trim().to_string();
                    if trimmed.is_empty() {
                        eprintln!(
                            "{}",
                            json!({
                                "ok": false,
                                "error_code": "INVALID_PURGE_SCOPE",
                                "message": "Invalid purge scope: --id requires a non-empty shard ID."
                            })
                        );
                        return ExitCode::BadRequest;
                    }
                    Some(trimmed)
                }
                (None, true) => None,
            };
            let scope = match single_id_owned.as_deref() {
                Some(sid) => PurgeScope::SingleId(sid),
                None => PurgeScope::AllNamespace,
            };
            let storage = StorageManager::new(Some(&repo));
            match purge_shards_scoped(&storage, &repo, scope, secure) {
                Ok(rep) => {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                    ExitCode::Ok
                }
                Err(e) => {
                    eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                    ExitCode::BadRequest
                }
            }
        }
        MemoryCommands::Prune { repo } => {
            let storage = StorageManager::new(Some(&repo));
            let resolver = UnifiedSymbolResolver::new();
            match prune_shards_with_resolver(&storage, &repo, &resolver) {
                Ok(cnt) => {
                    println!("{}", json!({"ok": true, "archived_count": cnt}));
                    ExitCode::Ok
                }
                Err(e) => {
                    eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                    ExitCode::BadRequest
                }
            }
        }
        MemoryCommands::Export { repo, output, all } => {
            let storage = StorageManager::new(Some(&repo));
            match export_shards(&storage, &repo, all) {
                Ok(shards) => {
                    let mut out_txt = String::new();
                    for s in &shards {
                        out_txt.push_str(&serde_json::to_string(s).unwrap_or_default());
                        out_txt.push('\n');
                    }
                    if let Some(op) = output {
                        if let Err(e) = std::fs::write(&op, &out_txt) {
                            eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                            return ExitCode::BadRequest;
                        }
                        println!("{}", json!({"ok": true, "exported": shards.len(), "output": op}));
                    } else {
                        print!("{out_txt}");
                    }
                    ExitCode::Ok
                }
                Err(e) => {
                    eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                    ExitCode::BadRequest
                }
            }
        }
        MemoryCommands::Import { repo, input } => {
            let raw = match std::fs::read_to_string(&input) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!(
                        "{}",
                        json!({"ok": false, "error_code": "BAD_REQUEST", "message": e.to_string()})
                    );
                    return ExitCode::BadRequest;
                }
            };
            let incoming = match parse_import_jsonl(&raw) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!(
                        "{}",
                        json!({"ok": false, "error_code": "INVALID_IMPORT_INPUT", "message": e.to_string()})
                    );
                    return ExitCode::BadRequest;
                }
            };
            let storage = StorageManager::new(Some(&repo));
            let resolver = UnifiedSymbolResolver::new();
            match import_shards_detailed_with_resolver(&storage, &repo, &incoming, &resolver) {
                Ok(rep) => {
                    println!("{}", serde_json::to_string(&rep).unwrap_or_default());
                    ExitCode::Ok
                }
                Err(priornoesis_memory::MemoryError::InvalidInput(msg)) => {
                    eprintln!(
                        "{}",
                        json!({"ok": false, "error_code": "INVALID_IMPORT_INPUT", "message": msg})
                    );
                    ExitCode::BadRequest
                }
                Err(e) => {
                    eprintln!(
                        "{}",
                        json!({"ok": false, "error_code": "BAD_REQUEST", "message": e.to_string()})
                    );
                    ExitCode::BadRequest
                }
            }
        }
        MemoryCommands::Doctor { repo } => {
            let storage = StorageManager::new(Some(&repo));
            let resolver = UnifiedSymbolResolver::new();
            match doctor_relocations_with_resolver(&storage, &repo, &resolver) {
                Ok(cands) => {
                    println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "relocation_candidates": cands})).unwrap_or_default());
                    ExitCode::Ok
                }
                Err(e) => {
                    eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                    ExitCode::BadRequest
                }
            }
        }
        MemoryCommands::UpgradeAnchors {
            repo,
            allow_python_bridge,
        } => {
            let storage = StorageManager::new(Some(&repo));
            let resolver = UnifiedSymbolResolver::with_python_bridge(allow_python_bridge);
            match upgrade_legacy_anchors(&storage, &repo, &resolver) {
                Ok(rep) => {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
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
