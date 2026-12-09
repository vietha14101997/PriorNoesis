use crate::adapters::{detect_hook_host, format_hook_response, normalize_lifecycle_event, HookHost};
use crate::NormalizedEventType;
use priornoesis_anchor::capsule::format_drift_banner_checked;
use priornoesis_anchor::meter::{evaluate_pre_invocation_nudge, next_nudge_delta, NudgeDecision};
use priornoesis_anchor::shadow::{
    extract_accessed_file_paths, extract_tool_name_and_args, extract_tool_output_chars,
    has_shadow_state_for_scope, render_shadow_capsule_checked, update_shadow_and_check_milestone,
    ShadowState,
};
use priornoesis_anchor::store::{
    commit_capsule_emitted_cas, commit_shadow_emitted_cas, load_shadow_state,
    mark_capsule_needs_reinject, mark_shadow_needs_reinject_atomic, resolve_anchor_lookup,
    update_meter_atomic, update_shadow_observations_atomic, AnchorLookupResult,
};
use priornoesis_anchor::transcript::{
    anchor_meter_to_observation, measure_transcript_for_meter_detailed, observe_live_transcript,
    TranscriptMeasureReport, TranscriptObservation, TranscriptParserKind,
};
use priornoesis_anchor::{NUDGE_COOLDOWN_SECONDS, SINGLE_TOOL_FLOOD_TOKENS};
use priornoesis_core::git::{find_nearest_git_root, git_snapshot};
use priornoesis_core::session::{resolve_session_identity_with_mode, ResolveMode};
use priornoesis_core::{
    estimate_tokens, framed_blake3_hex, now_unix_secs, AnchorScopeKind, AnchorScopeV2,
    HostSessionKey, Platform,
};
use priornoesis_memory::recall::{
    commit_bound_delivery_receipts, prepare_hook_file_recall_with_resolver,
    prepare_hook_session_recall_with_resolver, resolve_delivery_scope_identity,
    revalidate_queued_memory_delivery, BoundDeliveryTarget, DeliveredShardRef,
    QueuedMemoryRevalidation,
};
use priornoesis_memory::{AnchorResolver, LegacyV1Resolver};
use priornoesis_storage::{CacheDb, LockWaitBudget, StorageManager};
use rusqlite::{params, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static PENDING_NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_pending_item_nonce(boundary_digest: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let seq = PENDING_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    framed_blake3_hex(&[
        (b"DOM", b"PENDING_ITEM_NONCE_V1"),
        (b"NS", &nanos.to_le_bytes()),
        (b"PID", &pid.to_le_bytes()),
        (b"SEQ", &seq.to_le_bytes()),
        (b"BND", boundary_digest.as_bytes()),
    ])[..32]
        .to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingHookItem {
    pub text: String,
    pub action: String,
    pub skill: String,
    pub repo: String,
    pub platform: String,
    pub session_id: Option<String>,
    pub compact_epoch: Option<i64>,
    pub delivered_shards: Vec<DeliveredShardRef>,
    pub channel: String,
    #[serde(default)]
    pub meta_extra: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoppedPendingRef {
    pub row_id: i64,
    pub boundary_digest: String,
    pub text_hash: String,
    pub item_nonce: String,
    /// Queued Memory recall (file/session recall or shard-bearing) vs Anchor/gate continuity item.
    pub is_memory_recall: bool,
}

#[derive(Debug, Clone)]
pub struct CapsuleCommitOp {
    pub scope_key: String,
    pub expected_revision: i64,
    pub expected_save_nonce: String,
    pub expected_reinject_epoch: i64,
    pub expected_compact_epoch: i64,
    pub recipient_platform: Platform,
    pub recipient_session_id: String,
}

#[derive(Debug, Clone)]
pub struct ShadowCommitOp {
    pub scope_key: String,
    pub expected_shadow_gen: i64,
    pub expected_reinject_epoch: i64,
    pub expected_compact_epoch: i64,
}

#[derive(Debug, Clone)]
pub enum MeterCommitOp {
    ResetAfterInject {
        expected_compact_epoch: i64,
        expected_transcript_generation: u64,
        expected_accumulated_tokens: i64,
        expected_tool_calls: i64,
        transcript_path: Option<String>,
        transcript_bytes: u64,
        transcript_inode: u64,
        transcript_read_offset: u64,
        is_antigravity_jsonl: bool,
    },
    ApplyPreNudge {
        expected_compact_epoch: i64,
        expected_transcript_generation: u64,
        transcript_path: Option<String>,
        last_transcript_nudge_tokens: i64,
        last_nudge_tokens: i64,
        epoch_nudge_count: i64,
        last_nudge_ts: f64,
        high_water_warned_at_tokens: i64,
        accumulated_tool_tokens: i64,
    },
    ApplyToolNudge {
        expected_compact_epoch: i64,
        last_tool_nudge_tokens: i64,
        last_nudge_tokens: i64,
        epoch_nudge_count: i64,
        last_nudge_ts: f64,
    },
}

#[derive(Debug, Clone)]
pub struct HookCommitPlan {
    pub items: Vec<PendingHookItem>,
    pub platform: Platform,
    pub default_repo: PathBuf,
    pub session_id: Option<String>,
    pub agy_pref_emitted_epoch: Option<i64>,
    pub popped_pending_refs: Vec<PoppedPendingRef>,
    pub discarded_pending_refs: Vec<PoppedPendingRef>,
    pub capsule_commit: Option<CapsuleCommitOp>,
    pub shadow_commit: Option<ShadowCommitOp>,
    pub meter_commit: Option<MeterCommitOp>,
    pub dedup_sig: Option<String>,
    pub is_silent: bool,
    pub event_name: String,
}

#[derive(Debug, Clone)]
pub struct HookPreparedOutput {
    pub stdout_json: String,
    pub commit_plan: Option<HookCommitPlan>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookEmitOutcome {
    EmittedAndCommitted,
    EmittedNoCommitPlan,
    WriteFailed(String),
    FlushFailed(String),
}

pub fn dispatch_hook_to_writer<W: Write>(
    raw_stdin: &str,
    storage: &StorageManager,
    resolver: &dyn AnchorResolver,
    writer: &mut W,
) -> HookEmitOutcome {
    dispatch_hook_to_writer_with_platform(raw_stdin, storage, resolver, None, writer)
}

pub fn dispatch_hook_to_writer_with_platform<W: Write>(
    raw_stdin: &str,
    storage: &StorageManager,
    resolver: &dyn AnchorResolver,
    explicit_platform: Option<&str>,
    writer: &mut W,
) -> HookEmitOutcome {
    let prepared = prepare_hook_response_with_platform(
        raw_stdin,
        storage,
        resolver,
        explicit_platform,
    );
    dispatch_prepared_to_writer(prepared, storage, writer, false)
}

/// Like [`dispatch_hook_to_writer_with_platform`], but `null_sink` marks a writer whose descriptor is the OS
/// null device (`MEMORY-06A-R2`): Anchor/meter/dedup commits proceed as usual, while Memory delivery receipts
/// are not recorded and popped queued Memory recall rows are retained for a later qualifying emission.
pub fn dispatch_hook_to_writer_with_platform_and_sink<W: Write>(
    raw_stdin: &str,
    storage: &StorageManager,
    resolver: &dyn AnchorResolver,
    explicit_platform: Option<&str>,
    writer: &mut W,
    null_sink: bool,
) -> HookEmitOutcome {
    let prepared = prepare_hook_response_with_platform(raw_stdin, storage, resolver, explicit_platform);
    dispatch_prepared_to_writer(prepared, storage, writer, null_sink)
}

fn dispatch_prepared_to_writer<W: Write>(
    prepared: HookPreparedOutput,
    storage: &StorageManager,
    writer: &mut W,
    null_sink: bool,
) -> HookEmitOutcome {
    if let Err(e) = writeln!(writer, "{}", prepared.stdout_json) {
        return HookEmitOutcome::WriteFailed(e.to_string());
    }
    if let Err(e) = writer.flush() {
        return HookEmitOutcome::FlushFailed(e.to_string());
    }
    match prepared.commit_plan {
        Some(plan) => {
            commit_emitted_with_sink(storage, &plan, null_sink);
            HookEmitOutcome::EmittedAndCommitted
        }
        None => HookEmitOutcome::EmittedNoCommitPlan,
    }
}

fn compute_hook_dedup_sig(
    platform: Platform,
    session_id: Option<&str>,
    identity_conflict: bool,
    task_id: Option<&str>,
    role: Option<&str>,
    event_name: &str,
    raw_stdin: &str,
) -> String {
    let sig_full = framed_blake3_hex(&[
        (b"DOM", b"HOOK_DEDUP_V2"),
        (b"PLAT", platform.as_str().as_bytes()),
        (b"CONF", if identity_conflict { b"1" } else { b"0" }),
        (b"SESS_P", if session_id.is_some() { b"1" } else { b"0" }),
        (b"SESS", session_id.unwrap_or("").as_bytes()),
        (b"TASK_P", if task_id.is_some() { b"1" } else { b"0" }),
        (b"TASK", task_id.unwrap_or("").as_bytes()),
        (b"ROLE_P", if role.is_some() { b"1" } else { b"0" }),
        (b"ROLE", role.unwrap_or("").as_bytes()),
        (b"EV", event_name.as_bytes()),
        (b"RAW", raw_stdin.as_bytes()),
    ]);
    sig_full[..20].to_string()
}

/// Strictly read-only dedup check during `prepare`: dedup rows are written ONLY in `commit_emitted`
/// so a failed write or flush never suppresses immediate retry (`C4`).
fn is_recently_committed_duplicate(cache_db: &CacheDb, sig: &str) -> bool {
    let now = now_unix_secs();
    let exists: Option<f64> = cache_db
        .conn()
        .query_row(
            "SELECT created_at FROM hook_dedup WHERE sig_hash = ?1",
            params![sig],
            |r| r.get(0),
        )
        .ok();
    exists.is_some_and(|ts| (now - ts) < 2.5)
}

fn record_hook_dedup_committed(cache_db: &CacheDb, sig: &str) {
    let now = now_unix_secs();
    let _ = cache_db
        .conn()
        .execute("DELETE FROM hook_dedup WHERE (?1 - created_at) >= 2.5", params![now]);
    let _ = cache_db.conn().execute(
        "INSERT INTO hook_dedup (sig_hash, created_at) VALUES (?1, ?2)
         ON CONFLICT(sig_hash) DO UPDATE SET created_at = excluded.created_at",
        params![sig, now],
    );
}

fn queue_agy_pending(
    cache_db: &CacheDb,
    platform: Platform,
    session_id: &str,
    boundary_digest: &str,
    items: &[PendingHookItem],
) {
    if items.is_empty() || session_id.trim().is_empty() || session_id.eq_ignore_ascii_case("default")
    {
        return;
    }
    let hkey = HostSessionKey::new(platform, session_id).storage_key();
    let now = now_unix_secs();
    let expires = now + 900.0;
    for it in items {
        let thash_full = framed_blake3_hex(&[
            (b"DOM", b"PENDING_ITEM_V2"),
            (b"BND", boundary_digest.as_bytes()),
            (b"TXT", it.text.trim().as_bytes()),
        ]);
        let thash = &thash_full[..20];
        let nonce = next_pending_item_nonce(boundary_digest);
        if let Ok(json_s) = serde_json::to_string(it) {
            let _ = cache_db.conn().execute(
                "INSERT INTO hook_pending_queue
                 (host_session_key, text_hash, item_json, boundary_digest, item_nonce, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(host_session_key, text_hash) DO UPDATE SET
                   item_json = excluded.item_json,
                   boundary_digest = excluded.boundary_digest,
                   item_nonce = excluded.item_nonce,
                   created_at = excluded.created_at,
                   expires_at = excluded.expires_at",
                params![&hkey, thash, json_s, boundary_digest, nonce, now, expires],
            );
        }
    }
    let _ = cache_db.conn().execute(
        "DELETE FROM hook_pending_queue
         WHERE host_session_key = ?1
           AND id NOT IN (
               SELECT id FROM hook_pending_queue WHERE host_session_key = ?1 ORDER BY id DESC LIMIT 6
           )",
        params![&hkey],
    );
}

/// Strictly read-only peek for pending Antigravity items matching the current boundary (`C4`/`D5`).
/// Deletion happens ONLY inside `commit_emitted` matching `(id, host_session_key, boundary_digest, text_hash, item_nonce)`.
fn peek_agy_pending(
    cache_db: &CacheDb,
    platform: Platform,
    session_id: &str,
    boundary_digest: &str,
    current_repo: &str,
) -> Vec<(PoppedPendingRef, PendingHookItem)> {
    let hkey = HostSessionKey::new(platform, session_id).storage_key();
    let now = now_unix_secs();
    let mut out = Vec::new();
    if let Ok(mut stmt) = cache_db.conn().prepare(
        "SELECT id, item_json, expires_at, boundary_digest, text_hash, item_nonce
         FROM hook_pending_queue
         WHERE host_session_key = ?1
         ORDER BY id ASC",
    ) {
        if let Ok(rows) = stmt.query_map(params![&hkey], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, f64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
            ))
        }) {
            for (row_id, raw_json, exp, b_dig, t_hash, i_nonce) in rows.flatten() {
                if exp <= now {
                    continue;
                }
                let Ok(item) = serde_json::from_str::<PendingHookItem>(&raw_json) else {
                    continue;
                };
                if item.text.trim().is_empty() {
                    continue;
                }
                let is_memory_recall = !item.delivered_shards.is_empty()
                    || matches!(
                        item.action.as_str(),
                        "hook_file_recall" | "hook_session_recall"
                    );
                let boundary_matches = if !b_dig.is_empty() {
                    b_dig == boundary_digest
                } else {
                    // Fail closed for Anchor AND queued Memory recall items when boundary_digest is absent.
                    item.skill != "anchor" && !is_memory_recall && item.repo == current_repo
                };
                if boundary_matches {
                    out.push((
                        PoppedPendingRef {
                            row_id,
                            boundary_digest: b_dig,
                            text_hash: t_hash,
                            item_nonce: i_nonce,
                            is_memory_recall,
                        },
                        item,
                    ));
                }
            }
        }
    }
    out
}

fn resolve_workspace_root_from_hint_for_platform(
    hint: Option<&str>,
    explicit_platform: Option<&str>,
) -> PathBuf {
    let host_env_dir = match explicit_platform.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("devin") => std::env::var("DEVIN_PROJECT_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty()),
        Some("claude") => std::env::var("CLAUDE_PROJECT_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty()),
        Some("codex") => std::env::var("CODEX_PROJECT_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty()),
        Some("antigravity") | Some("cli") => None,
        _ => std::env::var("DEVIN_PROJECT_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("CLAUDE_PROJECT_DIR")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| {
                std::env::var("CODEX_PROJECT_DIR")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            }),
    };
    let raw = hint
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or(host_env_dir)
        .unwrap_or_else(|| ".".to_string());
    let p = priornoesis_core::paths::expand_tilde(&raw);
    let mut canon = std::fs::canonicalize(&p).unwrap_or(p);
    if canon.is_file() {
        if let Some(par) = canon.parent() {
            canon = par.to_path_buf();
        }
    }
    find_nearest_git_root(&canon).unwrap_or(canon)
}

pub fn prepare_hook_response(raw_stdin: &str, storage: &StorageManager) -> HookPreparedOutput {
    let resolver = LegacyV1Resolver::new();
    prepare_hook_response_with_platform(raw_stdin, storage, &resolver, None)
}

pub fn prepare_hook_response_with_resolver(
    raw_stdin: &str,
    storage: &StorageManager,
    resolver: &dyn AnchorResolver,
) -> HookPreparedOutput {
    prepare_hook_response_with_platform(raw_stdin, storage, resolver, None)
}

pub fn prepare_hook_response_with_platform(
    raw_stdin: &str,
    storage: &StorageManager,
    resolver: &dyn AnchorResolver,
    explicit_platform: Option<&str>,
) -> HookPreparedOutput {
    if raw_stdin.trim().is_empty() {
        return HookPreparedOutput {
            stdout_json: "{}".to_string(),
            commit_plan: None,
        };
    }
    let Ok(payload) = serde_json::from_str::<Value>(raw_stdin) else {
        return HookPreparedOutput {
            stdout_json: "{}".to_string(),
            commit_plan: None,
        };
    };
    if !payload.is_object() {
        return HookPreparedOutput {
            stdout_json: "{}".to_string(),
            commit_plan: None,
        };
    }

    let host = match explicit_platform.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("antigravity") => HookHost::Antigravity,
        Some("claude" | "codex" | "devin" | "cli") => HookHost::StandardHook,
        _ => detect_hook_host(&payload),
    };
    let event_name = payload
        .get("hookEventName")
        .or_else(|| payload.get("hook_event_name"))
        .or_else(|| payload.get("event"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let ws_hint = payload
        .get("cwd")
        .and_then(|v| v.as_str())
        .or_else(|| {
            payload
                .get("workspacePaths")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
        });
    let root = resolve_workspace_root_from_hint_for_platform(ws_hint, explicit_platform);
    let ident = resolve_session_identity_with_mode(
        None,
        None,
        None,
        explicit_platform,
        Some(&payload),
        Some(&root),
        ResolveMode::HookPayload,
    );

    // C5: Gate ONLY Anchor-private state on valid non-conflicting session identity;
    // preserve non-Anchor Memory recall & silent-hook telemetry when session_id is missing/"default"/conflicting.
    let anchor_session_id = (!ident.identity_conflict)
        .then(|| ident.session_id.clone())
        .flatten();

    // Fail-open on cache.sqlite lock contention (>25ms budget)
    let Ok(mut cache_db) = storage.open_cache_db(LockWaitBudget::DEFAULT_SILENT_HOOK) else {
        return HookPreparedOutput {
            stdout_json: "{}".to_string(),
            commit_plan: None,
        };
    };

    let dedup_sig = compute_hook_dedup_sig(
        ident.platform,
        anchor_session_id.as_deref(),
        ident.identity_conflict,
        ident.task_id.as_deref(),
        ident.role.as_deref(),
        &event_name,
        raw_stdin,
    );
    if is_recently_committed_duplicate(&cache_db, &dedup_sig) {
        return HookPreparedOutput {
            stdout_json: "{}".to_string(),
            commit_plan: None,
        };
    }

    // Hot-path: avoid running `git status --porcelain` on every hook! Use gix-discover/gix-ref only.
    let snap = git_snapshot(&root, false);
    let norm_type = normalize_lifecycle_event(&event_name, &payload);
    let now = now_unix_secs();

    let session_scope = anchor_session_id.as_deref().and_then(|sid| {
        AnchorScopeV2::session_private(
            ident.platform,
            &snap.repo_root,
            &snap.state_key,
            Some(&snap.branch),
            sid,
            ident.task_id.as_deref(),
            ident.role.as_deref(),
        )
    });
    let scope_key = session_scope.as_ref().map(|sc| sc.scope_hash());
    let boundary_digest = session_scope.as_ref().map(|sc| sc.boundary_digest());

    let shadow_state: Option<ShadowState> = scope_key
        .as_deref()
        .map(|sk| load_shadow_state(&cache_db, sk));
    let mut active_subrepos = HashSet::new();
    if let Some(ref sh) = shadow_state {
        if !snap.is_direct_git && !snap.sub_repos.is_empty() {
            for sr in &snap.sub_repos {
                if let Some(info) = sh.shadow_touched_subrepos.get(&sr.name) {
                    if info.branch == sr.branch {
                        active_subrepos.insert(sr.name.clone());
                    }
                }
            }
        }
    }

    let state_db_res = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL);
    let lookup = if let (Some(_sid), Some(_sc)) = (&anchor_session_id, &session_scope) {
        let state_db_arg = state_db_res.as_ref().map_err(|e| e.to_string());
        let state_db_for_lookup = match state_db_arg {
            Ok(db) => Ok(db),
            Err(ref msg) => Err(msg.as_str()),
        };
        Some(resolve_anchor_lookup(
            state_db_for_lookup,
            &root,
            &snap,
            ident.platform,
            ident.task_id.as_deref(),
            anchor_session_id.as_deref(),
            ident.role.as_deref(),
            ident.identity_conflict,
            true,
            (!active_subrepos.is_empty()).then_some(&active_subrepos),
        ))
    } else {
        None
    };

    let t_path_hint = payload
        .get("transcriptPath")
        .or_else(|| payload.get("transcript_path"))
        .and_then(|v| v.as_str());
    let t_obs = if let Some(ref sid) = anchor_session_id {
        observe_live_transcript(ident.platform, t_path_hint, Some(sid.as_str()))
    } else {
        TranscriptObservation::default()
    };

    // 1. Explicit compaction lifecycle events
    if matches!(
        norm_type,
        NormalizedEventType::CompactBefore | NormalizedEventType::CompactAfter
    ) {
        if let (Some(ref sid), Some(ref sc), Some(ref sk)) =
            (&anchor_session_id, &session_scope, &scope_key)
        {
            let meter_res = update_meter_atomic(&mut cache_db, ident.platform, sid, |m| {
                m.lifecycle_tracked = true;
                if norm_type == NormalizedEventType::CompactBefore {
                    let ep = m.bump_compact_epoch(now, 0.0);
                    m.reset_epoch_counters();
                    m.provider_usage_tokens = None;
                    m.compact_pending_completion_epoch = Some(ep);
                    m.post_compact_activity_observed = false;
                    anchor_meter_to_observation(m, &t_obs);
                    (ep, true)
                } else {
                    let prev_ep = m.compact_epoch;
                    let ep = m.bump_compact_epoch(now, 5.0);
                    if ep > prev_ep {
                        m.reset_epoch_counters();
                        m.provider_usage_tokens = None;
                        m.compact_pending_completion_epoch = None;
                        m.post_compact_activity_observed = false;
                        anchor_meter_to_observation(m, &t_obs);
                        (ep, true)
                    } else if m.compact_pending_completion_epoch == Some(ep)
                        && !m.post_compact_activity_observed
                    {
                        // Legitimate completion of an immediately preceding PreCompact without resetting new activity
                        m.compact_pending_completion_epoch = None;
                        m.provider_usage_tokens = None;
                        anchor_meter_to_observation(m, &t_obs);
                        (ep, true)
                    } else {
                        // Duplicate/delayed CompactAfter within same epoch must NOT erase genuine growth or re-anchor baseline.
                        if m.compact_pending_completion_epoch == Some(ep) {
                            m.compact_pending_completion_epoch = None;
                        }
                        (ep, false)
                    }
                }
            });
            let (new_epoch, should_rearm_reinject) = meter_res.map(|(v, _)| v).unwrap_or((0, false));
            if should_rearm_reinject {
                if let Some(ref lk) = lookup {
                    match lk {
                        AnchorLookupResult::FoundEligible { ref record, .. } => {
                            if let Ok(ref sdb) = state_db_res {
                                let _ = mark_capsule_needs_reinject(
                                    sdb,
                                    &record.scope_key,
                                    record.revision,
                                    &record.save_nonce,
                                    new_epoch,
                                );
                            }
                        }
                        AnchorLookupResult::ConfirmedAbsent => {
                            if shadow_state
                                .as_ref()
                                .is_some_and(|sh| has_shadow_state_for_scope(sh, Some(&snap), sc))
                            {
                                let _ = mark_shadow_needs_reinject_atomic(
                                    &mut cache_db,
                                    sk,
                                    new_epoch,
                                );
                            }
                        }
                        AnchorLookupResult::Ineligible {
                            expired_record: Some(ref exp),
                            ..
                        } => {
                            if shadow_state.as_ref().is_some_and(|sh| {
                                sh.shadow_updated_at > exp.saved_at
                                    && has_shadow_state_for_scope(sh, Some(&snap), sc)
                            }) {
                                let _ = mark_shadow_needs_reinject_atomic(
                                    &mut cache_db,
                                    sk,
                                    new_epoch,
                                );
                            }
                        }
                        AnchorLookupResult::UnavailableOrUnreadable { .. }
                        | AnchorLookupResult::Ambiguous { .. }
                        | AnchorLookupResult::Ineligible {
                            expired_record: None, ..
                        } => {}
                    }
                }
            }
        }
        return HookPreparedOutput {
            stdout_json: "{}".to_string(),
            commit_plan: Some(HookCommitPlan {
                items: Vec::new(),
                platform: ident.platform,
                default_repo: root,
                session_id: anchor_session_id,
                agy_pref_emitted_epoch: None,
                popped_pending_refs: Vec::new(),
                discarded_pending_refs: Vec::new(),
                capsule_commit: None,
                shadow_commit: None,
                meter_commit: None,
                dedup_sig: Some(dedup_sig),
                is_silent: true,
                event_name,
            }),
        };
    }

    // 2. SessionStart / SessionResume / PreInvocation / UserPromptSubmit
    if matches!(
        norm_type,
        NormalizedEventType::SessionStart
            | NormalizedEventType::SessionResume
            | NormalizedEventType::PreInvocation
    ) {
        let mut emit_items: Vec<PendingHookItem> = Vec::new();
        let mut popped_pending_refs: Vec<PoppedPendingRef> = Vec::new();
        let mut discarded_pending_refs: Vec<PoppedPendingRef> = Vec::new();
        let current_repo_str = root.to_string_lossy().into_owned();

        let mut capsule_commit: Option<CapsuleCommitOp> = None;
        let mut shadow_commit: Option<ShadowCommitOp> = None;
        let mut meter_commit: Option<MeterCommitOp> = None;
        let mut memory_delivery_epoch: Option<i64> = None;
        let mut agy_pref_emitted_epoch: Option<i64> = None;

        if let (Some(ref sid), Some(ref sc), Some(ref sk), Some(ref bnd), Some(lk)) = (
            &anchor_session_id,
            &session_scope,
            &scope_key,
            &boundary_digest,
            lookup,
        ) {
            let (
                (new_compact_event, shrunk_after_compact, t_toks, transcript_usable),
                meter,
            ) = update_meter_atomic(&mut cache_db, ident.platform, sid, |m| {
                if t_obs.parser != TranscriptParserKind::Unavailable
                    || m.transcript_path.is_some()
                    || host == HookHost::StandardHook
                {
                    m.lifecycle_tracked = true;
                }
                let rep: TranscriptMeasureReport = measure_transcript_for_meter_detailed(m, &t_obs);
                let nce = rep.new_compact_detected;
                let shrunk = rep.shrunk_after_compact;
                if nce || shrunk {
                    let prev_ep = m.compact_epoch;
                    let ep = m.bump_compact_epoch(now, 5.0);
                    if ep > prev_ep || shrunk {
                        m.reset_epoch_counters();
                        m.compact_pending_completion_epoch = None;
                        m.post_compact_activity_observed = false;
                    }
                } else if rep.growth_bytes > 0 {
                    m.post_compact_activity_observed = true;
                }
                (nce, shrunk, rep.est_tokens, rep.measurement_usable)
            })
            .unwrap_or_else(|_| ((false, false, 0, false), Default::default()));

            memory_delivery_epoch = meter.lifecycle_tracked.then_some(meter.compact_epoch);

            if host == HookHost::Antigravity
                && matches!(event_name.as_str(), "PreInvocation" | "SessionStart")
            {
                let canonical_live_root = std::fs::canonicalize(&root).ok();
                for (pref, mut item) in
                    peek_agy_pending(&cache_db, ident.platform, sid, bnd, &current_repo_str)
                {
                    let is_memory_recall = !item.delivered_shards.is_empty()
                        || matches!(
                            item.action.as_str(),
                            "hook_file_recall" | "hook_session_recall"
                        );
                    if !is_memory_recall {
                        popped_pending_refs.push(pref);
                        emit_items.push(item);
                        continue;
                    }
                    let item_platform = Platform::parse_lossy(&item.platform);
                    if item.session_id.as_deref() != Some(sid.as_str())
                        || item_platform != ident.platform
                    {
                        discarded_pending_refs.push(pref);
                        continue;
                    }
                    let Some(ref canon_root) = canonical_live_root else {
                        // Live workspace boundary unavailable -> conservative omit, preserve queue item.
                        continue;
                    };
                    if !item.repo.is_empty() {
                        let Ok(canon_item_repo) = std::fs::canonicalize(&item.repo) else {
                            discarded_pending_refs.push(pref);
                            continue;
                        };
                        if !canon_item_repo.starts_with(canon_root) {
                            discarded_pending_refs.push(pref);
                            continue;
                        }
                    }
                    let include_prefs = item.action == "hook_session_recall"
                        || item.channel == "hook_session";
                    match revalidate_queued_memory_delivery(
                        storage,
                        &cache_db,
                        &root,
                        &item.delivered_shards,
                        include_prefs,
                        ident.platform,
                        Some(sid.as_str()),
                        memory_delivery_epoch,
                        resolver,
                    ) {
                        QueuedMemoryRevalidation::StillEligible => {
                            item.repo = current_repo_str.clone();
                            item.compact_epoch = memory_delivery_epoch;
                            popped_pending_refs.push(pref);
                            emit_items.push(item);
                        }
                        QueuedMemoryRevalidation::OmitIneligible
                        | QueuedMemoryRevalidation::OmitAlreadyDelivered => {
                            discarded_pending_refs.push(pref);
                        }
                        QueuedMemoryRevalidation::OmitUnavailable => {}
                    }
                }
            }
            let mut injected_capsule = false;
            let mut shadow_fallback_allowed = false;

            match lk {
                AnchorLookupResult::FoundEligible {
                    mut record,
                    compare_snap,
                    compare_dirty_known,
                } => {
                    let is_fresh = !record.capsule.goal.is_empty() && record.is_fresh_at(now);
                    let is_unconsumed_targeted = record.scope_kind == AnchorScopeKind::TargetedHandoff
                        && !record.injected_sessions.contains(sid);
                    let should_inject = is_fresh
                        && (record.needs_reinject
                            || new_compact_event
                            || shrunk_after_compact
                            || norm_type == NormalizedEventType::SessionResume
                            || is_unconsumed_targeted
                            || (event_name == "SessionStart"
                                && !record.injected_sessions.contains(sid)));
                    if should_inject {
                        if new_compact_event || shrunk_after_compact || !record.needs_reinject {
                            if let Ok(ref sdb) = state_db_res {
                                let target_rep = meter.compact_epoch.max(record.reinject_epoch);
                                if mark_capsule_needs_reinject(
                                    sdb,
                                    &record.scope_key,
                                    record.revision,
                                    &record.save_nonce,
                                    target_rep,
                                )
                                .unwrap_or(false)
                                {
                                    record.reinject_epoch = target_rep;
                                }
                            }
                        }
                        injected_capsule = true;
                        capsule_commit = Some(CapsuleCommitOp {
                            scope_key: record.scope_key.clone(),
                            expected_revision: record.revision,
                            expected_save_nonce: record.save_nonce.clone(),
                            expected_reinject_epoch: record.reinject_epoch,
                            expected_compact_epoch: meter.compact_epoch,
                            recipient_platform: ident.platform,
                            recipient_session_id: sid.clone(),
                        });
                        if let Some(ref sh) = shadow_state {
                            if sh.shadow_needs_reinject {
                                shadow_commit = Some(ShadowCommitOp {
                                    scope_key: sk.clone(),
                                    expected_shadow_gen: sh.shadow_gen,
                                    expected_reinject_epoch: sh.reinject_epoch,
                                    expected_compact_epoch: meter.compact_epoch,
                                });
                            }
                        }
                        meter_commit = Some(MeterCommitOp::ResetAfterInject {
                            expected_compact_epoch: meter.compact_epoch,
                            expected_transcript_generation: meter.transcript_generation,
                            expected_accumulated_tokens: meter.accumulated_tool_tokens,
                            expected_tool_calls: meter.tool_calls,
                            transcript_path: t_obs.path.clone(),
                            transcript_bytes: t_obs.bytes,
                            transcript_inode: t_obs.inode,
                            transcript_read_offset: meter.read_offset,
                            is_antigravity_jsonl: t_obs.parser
                                == TranscriptParserKind::AntigravityJsonl,
                        });
                        let base_md = record.render_safe_markdown();
                        let drift = format_drift_banner_checked(
                            &record.git_snapshot,
                            &compare_snap,
                            compare_dirty_known,
                        );
                        let cap_txt = if drift.is_empty() {
                            base_md
                        } else {
                            format!("{base_md}\n{drift}")
                        };
                        emit_items.push(PendingHookItem {
                            text: cap_txt,
                            action: "hook_capsule_inject".to_string(),
                            skill: "anchor".to_string(),
                            repo: current_repo_str.clone(),
                            platform: ident.platform.as_str().to_string(),
                            session_id: Some(sid.clone()),
                            compact_epoch: Some(meter.compact_epoch),
                            delivered_shards: Vec::new(),
                            channel: "hook_capsule".to_string(),
                            meta_extra: json!({}),
                        });
                    }
                }
                AnchorLookupResult::ConfirmedAbsent => {
                    shadow_fallback_allowed = true;
                }
                AnchorLookupResult::Ineligible {
                    expired_record: Some(exp),
                    ..
                } => {
                    // Strictly bounded expired-manual exception: newer eligible session shadow only.
                    if shadow_state
                        .as_ref()
                        .is_some_and(|sh| sh.shadow_updated_at > exp.saved_at)
                    {
                        shadow_fallback_allowed = true;
                    }
                }
                AnchorLookupResult::UnavailableOrUnreadable { .. }
                | AnchorLookupResult::Ambiguous { .. }
                | AnchorLookupResult::Ineligible {
                    expired_record: None, ..
                } => {}
            }

            let mut shadow_for_emit = shadow_state.clone();
            let should_shadow_inject = !injected_capsule
                && shadow_fallback_allowed
                && shadow_for_emit.as_ref().is_some_and(|sh| {
                    (new_compact_event || shrunk_after_compact || sh.shadow_needs_reinject)
                        && has_shadow_state_for_scope(sh, Some(&snap), sc)
                });

            if should_shadow_inject {
                if let Some(mut sh) = shadow_for_emit.take() {
                    if new_compact_event || shrunk_after_compact || !sh.shadow_needs_reinject {
                        if let Ok(Some((new_gen, new_rep))) =
                            mark_shadow_needs_reinject_atomic(&mut cache_db, sk, meter.compact_epoch)
                        {
                            sh.shadow_gen = new_gen;
                            sh.reinject_epoch = new_rep;
                            sh.shadow_needs_reinject = true;
                        }
                    }
                    shadow_commit = Some(ShadowCommitOp {
                        scope_key: sk.clone(),
                        expected_shadow_gen: sh.shadow_gen,
                        expected_reinject_epoch: sh.reinject_epoch,
                        expected_compact_epoch: meter.compact_epoch,
                    });
                    meter_commit = Some(MeterCommitOp::ResetAfterInject {
                        expected_compact_epoch: meter.compact_epoch,
                        expected_transcript_generation: meter.transcript_generation,
                        expected_accumulated_tokens: meter.accumulated_tool_tokens,
                        expected_tool_calls: meter.tool_calls,
                        transcript_path: t_obs.path.clone(),
                        transcript_bytes: t_obs.bytes,
                        transcript_inode: t_obs.inode,
                        transcript_read_offset: meter.read_offset,
                        is_antigravity_jsonl: t_obs.parser
                            == TranscriptParserKind::AntigravityJsonl,
                    });
                    let sh_txt = render_shadow_capsule_checked(&sh, &snap, false);
                    emit_items.push(PendingHookItem {
                        text: sh_txt,
                        action: "hook_shadow_inject".to_string(),
                        skill: "anchor".to_string(),
                        repo: current_repo_str.clone(),
                        platform: ident.platform.as_str().to_string(),
                        session_id: Some(sid.clone()),
                        compact_epoch: Some(meter.compact_epoch),
                        delivered_shards: Vec::new(),
                        channel: "hook_shadow".to_string(),
                        meta_extra: json!({}),
                    });
                }
            } else if !injected_capsule && norm_type == NormalizedEventType::PreInvocation {
                let mut meter_preview = meter.clone();
                if new_compact_event || shrunk_after_compact {
                    meter_preview.reset_epoch_counters();
                }
                match evaluate_pre_invocation_nudge(
                    &mut meter_preview,
                    t_toks,
                    transcript_usable,
                    now,
                )
                {
                    NudgeDecision::HighWater {
                        text,
                        provider_usage_tokens,
                        tier,
                    } => {
                        emit_items.retain(|it| {
                            !(it.action == "hook_anchor_nudge"
                                && it.meta_extra.get("kind").and_then(|v| v.as_str())
                                    == Some("meter"))
                        });
                        emit_items.push(PendingHookItem {
                            text,
                            action: "hook_anchor_nudge".to_string(),
                            skill: "anchor".to_string(),
                            repo: current_repo_str.clone(),
                            platform: ident.platform.as_str().to_string(),
                            session_id: Some(sid.clone()),
                            compact_epoch: Some(meter.compact_epoch),
                            delivered_shards: Vec::new(),
                            channel: "hook_nudge".to_string(),
                            meta_extra: json!({
                                "kind": "high_water",
                                "provider_usage_tokens": provider_usage_tokens,
                                "tier": tier,
                            }),
                        });
                        meter_commit = Some(MeterCommitOp::ApplyPreNudge {
                            expected_compact_epoch: meter.compact_epoch,
                            expected_transcript_generation: meter.transcript_generation,
                            transcript_path: t_obs.path.clone(),
                            last_transcript_nudge_tokens: meter_preview.last_transcript_nudge_tokens,
                            last_nudge_tokens: meter_preview.last_nudge_tokens,
                            epoch_nudge_count: meter_preview.epoch_nudge_count,
                            last_nudge_ts: meter_preview.last_nudge_ts,
                            high_water_warned_at_tokens: meter_preview.high_water_warned_at_tokens,
                            accumulated_tool_tokens: meter_preview.accumulated_tool_tokens,
                        });
                    }
                    NudgeDecision::Meter { text, tier } => {
                        emit_items.push(PendingHookItem {
                            text,
                            action: "hook_anchor_nudge".to_string(),
                            skill: "anchor".to_string(),
                            repo: current_repo_str.clone(),
                            platform: ident.platform.as_str().to_string(),
                            session_id: Some(sid.clone()),
                            compact_epoch: Some(meter.compact_epoch),
                            delivered_shards: Vec::new(),
                            channel: "hook_nudge".to_string(),
                            meta_extra: json!({"kind": "meter", "tier": tier}),
                        });
                        meter_commit = Some(MeterCommitOp::ApplyPreNudge {
                            expected_compact_epoch: meter.compact_epoch,
                            expected_transcript_generation: meter.transcript_generation,
                            transcript_path: t_obs.path.clone(),
                            last_transcript_nudge_tokens: meter_preview.last_transcript_nudge_tokens,
                            last_nudge_tokens: meter_preview.last_nudge_tokens,
                            epoch_nudge_count: meter_preview.epoch_nudge_count,
                            last_nudge_ts: meter_preview.last_nudge_ts,
                            high_water_warned_at_tokens: meter_preview.high_water_warned_at_tokens,
                            accumulated_tool_tokens: meter_preview.accumulated_tool_tokens,
                        });
                    }
                    NudgeDecision::None => {}
                }
            }

            if host == HookHost::Antigravity
                && event_name == "PreInvocation"
                && meter.lifecycle_tracked
                && meter.agy_pref_emitted_epoch != Some(meter.compact_epoch)
            {
                agy_pref_emitted_epoch = Some(meter.compact_epoch);
            }
        }

        // Channel 2a: OWNER_PREFERENCE recall ($0) — preserved even when anchor session_id is None/conflicting (C5).
        // Gate 1 (strictly read-only existence probes) + canonical dsig-v1: memory_seen_deliveries dedup
        // prevent redundant same-epoch repeats without suppressing mid-epoch new or materially changed preferences.
        let should_pref_recall = event_name == "SessionStart"
            || (host == HookHost::Antigravity && event_name == "PreInvocation");
        let mut committed_agy_pref_epoch = None;
        if should_pref_recall {
            let res = prepare_hook_session_recall_with_resolver(
                storage,
                &root,
                anchor_session_id.as_deref(),
                Some(ident.platform.as_str()),
                false,
                resolver,
            );
            if !res.banner.is_empty() {
                let emitted_count = res.delivered_shards.len();
                emit_items.push(PendingHookItem {
                    text: res.banner,
                    action: "hook_session_recall".to_string(),
                    skill: "memory".to_string(),
                    repo: current_repo_str,
                    platform: ident.platform.as_str().to_string(),
                    session_id: anchor_session_id.clone(),
                    compact_epoch: res.compact_epoch.or(memory_delivery_epoch),
                    delivered_shards: res.delivered_shards,
                    channel: "hook_session".to_string(),
                    meta_extra: json!({
                        "candidate_count": res.candidate_count,
                        "selected_count": res.selected_count,
                        "emitted_count": emitted_count,
                        "suppressed_count": res.suppressed_count,
                        "budget_omitted_count": res.budget_omitted_count,
                        "rendered_utf8_bytes": res.rendered_utf8_bytes,
                        "rendered_chars": res.rendered_chars,
                        "estimated_tokens": res.estimated_tokens,
                        "budget_limit_bytes": res.budget_limit_bytes,
                    }),
                });
                committed_agy_pref_epoch = agy_pref_emitted_epoch;
            }
        }

        let msgs: Vec<String> = emit_items.iter().map(|i| i.text.clone()).collect();
        let (stdout_json, emitted) = format_hook_response(host, &event_name, &msgs);
        return HookPreparedOutput {
            stdout_json,
            commit_plan: Some(HookCommitPlan {
                items: if emitted { emit_items } else { Vec::new() },
                platform: ident.platform,
                default_repo: root,
                session_id: anchor_session_id,
                agy_pref_emitted_epoch: if emitted {
                    committed_agy_pref_epoch
                } else {
                    None
                },
                popped_pending_refs: if emitted {
                    popped_pending_refs
                } else {
                    Vec::new()
                },
                discarded_pending_refs,
                capsule_commit: if emitted { capsule_commit } else { None },
                shadow_commit: if emitted { shadow_commit } else { None },
                meter_commit: if emitted { meter_commit } else { None },
                dedup_sig: Some(dedup_sig),
                is_silent: !emitted,
                event_name,
            }),
        };
    }

    // 3. PostToolUse / AfterTool
    if norm_type == NormalizedEventType::ToolCompleted {
        let mut pending_items = Vec::new();
        let mut tool_meter_commit = None;
        let mut post_memory_delivery_epoch: Option<i64> = None;

        if let (Some(ref sid), Some(ref sc), Some(ref sk)) =
            (&anchor_session_id, &session_scope, &scope_key)
        {
            let chars = extract_tool_output_chars(&payload);
            let est_toks = ((chars as f64) / 3.8).round().max(0.0) as i64;
            let (tool_name, _) = extract_tool_name_and_args(&payload);
            let low_tool = tool_name.to_ascii_lowercase();

            let (
                (acc, firewall_hit, nudge_txt_opt, last_tool_nudge, nudge_cnt, nudge_ts, meter_ep),
                tool_meter,
            ) = update_meter_atomic(&mut cache_db, ident.platform, sid, |m| {
                m.accumulated_tool_tokens += est_toks;
                m.tool_calls += 1;
                m.post_compact_activity_observed = true;
                let acc_now = m.accumulated_tool_tokens;
                let fw = matches!(
                    low_tool.as_str(),
                    "exec" | "bash" | "run_command" | "exec_command" | "shell"
                ) && est_toks >= SINGLE_TOOL_FLOOD_TOKENS;

                let mut ltn = m.last_tool_nudge_tokens;
                let mut ncnt = m.epoch_nudge_count;
                let mut nts = m.last_nudge_ts;
                let mut ntxt = None;
                if let Some(needed) = next_nudge_delta(ncnt) {
                    if (acc_now - ltn) >= needed && (now - nts) >= NUDGE_COOLDOWN_SECONDS {
                        ltn = acc_now;
                        ncnt += 1;
                        nts = now;
                        ntxt = Some(priornoesis_anchor::meter::format_anchor_meter_nudge(
                            &format!("~{}k est. raw tool tokens since last checkpoint.", acc_now / 1000),
                            ncnt == 1,
                        ));
                        if host == HookHost::Antigravity {
                            m.last_tool_nudge_tokens = ltn;
                            m.last_nudge_tokens = ltn;
                            m.epoch_nudge_count = ncnt;
                            m.last_nudge_ts = nts;
                        }
                    }
                }
                (acc_now, fw, ntxt, ltn, ncnt, nts, m.compact_epoch)
            })
            .unwrap_or_else(|_| ((0, false, None, 0, 0, 0.0, 0), Default::default()));

            let _ = acc;
            post_memory_delivery_epoch = tool_meter.lifecycle_tracked.then_some(meter_ep);

            if firewall_hit {
                pending_items.push(PendingHookItem {
                    text: format!(
                        "[Anchor Firewall] Last command emitted ~{}k est. tokens. Redirect verbose logs to `/tmp/*.log` and print only failing summaries.",
                        est_toks / 1000
                    ),
                    action: "hook_anchor_nudge".to_string(),
                    skill: "anchor".to_string(),
                    repo: root.to_string_lossy().into_owned(),
                    platform: ident.platform.as_str().to_string(),
                    session_id: Some(sid.clone()),
                    compact_epoch: Some(meter_ep),
                    delivered_shards: Vec::new(),
                    channel: "hook_nudge".to_string(),
                    meta_extra: json!({"kind": "firewall"}),
                });
            }

            if let Some(nudge_txt) = nudge_txt_opt {
                pending_items.push(PendingHookItem {
                    text: nudge_txt,
                    action: "hook_anchor_nudge".to_string(),
                    skill: "anchor".to_string(),
                    repo: root.to_string_lossy().into_owned(),
                    platform: ident.platform.as_str().to_string(),
                    session_id: Some(sid.clone()),
                    compact_epoch: Some(meter_ep),
                    delivered_shards: Vec::new(),
                    channel: "hook_nudge".to_string(),
                    meta_extra: json!({"kind": "meter"}),
                });
                if host != HookHost::Antigravity {
                    tool_meter_commit = Some(MeterCommitOp::ApplyToolNudge {
                        expected_compact_epoch: meter_ep,
                        last_tool_nudge_tokens: last_tool_nudge,
                        last_nudge_tokens: last_tool_nudge,
                        epoch_nudge_count: nudge_cnt,
                        last_nudge_ts: nudge_ts,
                    });
                }
            }

            let gates = update_shadow_observations_atomic(&mut cache_db, sk, |sh| {
                sh.bind_scope(sc);
                update_shadow_and_check_milestone(&payload, &root, &snap, sh)
            })
            .map(|(g, _)| g)
            .unwrap_or_default();
            if !gates.is_empty() {
                pending_items.push(PendingHookItem {
                    text: gates.join("\n"),
                    action: "hook_memory_gate".to_string(),
                    skill: "memory".to_string(),
                    repo: root.to_string_lossy().into_owned(),
                    platform: ident.platform.as_str().to_string(),
                    session_id: Some(sid.clone()),
                    compact_epoch: Some(meter_ep),
                    delivered_shards: Vec::new(),
                    channel: "hook_gate".to_string(),
                    meta_extra: json!({}),
                });
            }
        }

        // Channel 2b: File-anchored Memory recall ($0) — preserved even when anchor session_id is None/conflicting (C5).
        let accessed_files = extract_accessed_file_paths(&payload, &root);
        if !accessed_files.is_empty() {
            let res = prepare_hook_file_recall_with_resolver(
                storage,
                &root,
                &accessed_files,
                anchor_session_id.as_deref(),
                Some(ident.platform.as_str()),
                false,
                resolver,
            );
            if !res.banner.is_empty() {
                let emitted_count = res.delivered_shards.len();
                pending_items.push(PendingHookItem {
                    text: res.banner,
                    action: "hook_file_recall".to_string(),
                    skill: "memory".to_string(),
                    repo: root.to_string_lossy().into_owned(),
                    platform: ident.platform.as_str().to_string(),
                    session_id: anchor_session_id.clone(),
                    compact_epoch: res.compact_epoch.or(post_memory_delivery_epoch),
                    delivered_shards: res.delivered_shards,
                    channel: "hook_file".to_string(),
                    meta_extra: json!({
                        "candidate_count": res.candidate_count,
                        "selected_count": res.selected_count,
                        "emitted_count": emitted_count,
                        "suppressed_count": res.suppressed_count,
                        "budget_omitted_count": res.budget_omitted_count,
                        "rendered_utf8_bytes": res.rendered_utf8_bytes,
                        "rendered_chars": res.rendered_chars,
                        "estimated_tokens": res.estimated_tokens,
                        "budget_limit_bytes": res.budget_limit_bytes,
                    }),
                });
            }
        }

        if !pending_items.is_empty() {
            if host == HookHost::Antigravity {
                if let (Some(ref sid), Some(ref bnd)) = (&anchor_session_id, &boundary_digest) {
                    queue_agy_pending(&cache_db, ident.platform, sid, bnd, &pending_items);
                }
                return HookPreparedOutput {
                    stdout_json: "{}".to_string(),
                    commit_plan: Some(HookCommitPlan {
                        items: Vec::new(),
                        platform: ident.platform,
                        default_repo: root,
                        session_id: anchor_session_id,
                        agy_pref_emitted_epoch: None,
                        popped_pending_refs: Vec::new(),
                        discarded_pending_refs: Vec::new(),
                        capsule_commit: None,
                        shadow_commit: None,
                        meter_commit: None,
                        dedup_sig: Some(dedup_sig),
                        is_silent: true,
                        event_name,
                    }),
                };
            }
            let msgs: Vec<String> = pending_items.iter().map(|i| i.text.clone()).collect();
            let (stdout_json, emitted) = format_hook_response(host, "PostToolUse", &msgs);
            return HookPreparedOutput {
                stdout_json,
                commit_plan: Some(HookCommitPlan {
                    items: if emitted { pending_items } else { Vec::new() },
                    platform: ident.platform,
                    default_repo: root,
                    session_id: anchor_session_id,
                    agy_pref_emitted_epoch: None,
                    popped_pending_refs: Vec::new(),
                    discarded_pending_refs: Vec::new(),
                    capsule_commit: None,
                    shadow_commit: None,
                    meter_commit: if emitted { tool_meter_commit } else { None },
                    dedup_sig: Some(dedup_sig),
                    is_silent: !emitted,
                    event_name,
                }),
            };
        }

        return HookPreparedOutput {
            stdout_json: "{}".to_string(),
            commit_plan: Some(HookCommitPlan {
                items: Vec::new(),
                platform: ident.platform,
                default_repo: root,
                session_id: anchor_session_id,
                agy_pref_emitted_epoch: None,
                popped_pending_refs: Vec::new(),
                discarded_pending_refs: Vec::new(),
                capsule_commit: None,
                shadow_commit: None,
                meter_commit: None,
                dedup_sig: Some(dedup_sig),
                is_silent: true,
                event_name,
            }),
        };
    }

    HookPreparedOutput {
        stdout_json: "{}".to_string(),
        commit_plan: Some(HookCommitPlan {
            items: Vec::new(),
            platform: ident.platform,
            default_repo: root,
            session_id: anchor_session_id,
            agy_pref_emitted_epoch: None,
            popped_pending_refs: Vec::new(),
            discarded_pending_refs: Vec::new(),
            capsule_commit: None,
            shadow_commit: None,
            meter_commit: None,
            dedup_sig: Some(dedup_sig),
            is_silent: true,
            event_name,
        }),
    }
}

fn delete_pending_refs_atomic(
    cache_db: &mut CacheDb,
    platform: Platform,
    sid: &str,
    refs: &[PoppedPendingRef],
) {
    let hkey = HostSessionKey::new(platform, sid).storage_key();
    let now = now_unix_secs();
    if let Ok(tx) = cache_db
        .conn_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)
    {
        let _ = tx.execute(
            "DELETE FROM hook_pending_queue WHERE host_session_key = ?1 AND expires_at <= ?2",
            params![&hkey, now],
        );
        for pref in refs {
            let _ = tx.execute(
                "DELETE FROM hook_pending_queue
                 WHERE id = ?1
                   AND host_session_key = ?2
                   AND boundary_digest = ?3
                   AND text_hash = ?4
                   AND item_nonce = ?5",
                params![
                    pref.row_id,
                    &hkey,
                    &pref.boundary_digest,
                    &pref.text_hash,
                    &pref.item_nonce
                ],
            );
        }
        let _ = tx.commit();
    }
}

/// Commit delivered shards, pending queue deletions, capsule/shadow reinject clears,
/// meter nudge markers, dedup entry, and telemetry ONLY after stdout write & flush succeeded (`C4` + `D5`).
pub fn commit_emitted(storage: &StorageManager, plan: &HookCommitPlan) {
    commit_emitted_with_sink(storage, plan, false)
}

/// Post-emission commit. With `null_sink` (stdout is the OS null device) the bytes reached no consumer, so
/// only Memory qualification changes: no `memory_seen_deliveries` receipts, no Antigravity preference-emitted
/// marker, and popped queued Memory recall rows stay queued. Dedup rows, discarded (stale/ineligible/already
/// delivered) row deletion, popped Anchor/gate rows, capsule/shadow CAS, meter ops and telemetry are unchanged.
pub fn commit_emitted_with_sink(storage: &StorageManager, plan: &HookCommitPlan, null_sink: bool) {
    let Ok(mut cache_db) = storage.open_cache_db(LockWaitBudget::DEFAULT_SILENT_HOOK) else {
        return;
    };

    // Write 2.5s dedup entry ONLY after emission & flush succeeded, so failed retries succeed (`C4`).
    if let Some(ref sig) = plan.dedup_sig {
        record_hook_dedup_committed(&cache_db, sig);
    }

    if plan.is_silent || plan.items.is_empty() {
        if let Some(ref sid) = plan.session_id {
            if !plan.discarded_pending_refs.is_empty() {
                delete_pending_refs_atomic(
                    &mut cache_db,
                    plan.platform,
                    sid,
                    &plan.discarded_pending_refs,
                );
            }
        }
        let _ = cache_db.record_silent_hook_call(
            plan.platform.as_str(),
            Some(&plan.default_repo.to_string_lossy()),
            None,
        );
        return;
    }

    if let Some(ref sid) = plan.session_id {
        let hkey = HostSessionKey::new(plan.platform, sid).storage_key();

        // 1. Delete ONLY exact emitted or ineligible-omitted pending queue rows matching
        // `(id, host_session_key, boundary_digest, text_hash, item_nonce)` inside one atomic transaction (`C4`).
        let mut to_delete = Vec::with_capacity(
            plan.popped_pending_refs.len() + plan.discarded_pending_refs.len(),
        );
        to_delete.extend(
            plan.popped_pending_refs
                .iter()
                .filter(|r| !(null_sink && r.is_memory_recall))
                .cloned(),
        );
        to_delete.extend_from_slice(&plan.discarded_pending_refs);
        delete_pending_refs_atomic(&mut cache_db, plan.platform, sid, &to_delete);

        // 2. Conditionally commit capsule injection ONLY if live `compact_epoch` matches prepared epoch
        // and `(scope_key, revision, save_nonce, reinject_epoch, recipient)` all match.
        if let Some(ref cc) = plan.capsule_commit {
            let live_ep: Option<i64> = cache_db
                .conn()
                .query_row(
                    "SELECT compact_epoch FROM anchor_meters WHERE host_session_key = ?1",
                    params![&hkey],
                    |r| r.get(0),
                )
                .ok();
            let epoch_ok = live_ep.is_none_or(|ep| ep == cc.expected_compact_epoch);
            if epoch_ok {
                if let Ok(mut sdb) = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL) {
                    let _ = commit_capsule_emitted_cas(
                        &mut sdb,
                        &cc.scope_key,
                        cc.expected_revision,
                        &cc.expected_save_nonce,
                        cc.expected_reinject_epoch,
                        cc.recipient_platform,
                        &cc.recipient_session_id,
                    );
                }
            }
        }

        // 3. Conditionally clear shadow `needs_reinject` using generation + epoch CAS without overwriting `shadow_json`.
        if let Some(ref sc) = plan.shadow_commit {
            let _ = commit_shadow_emitted_cas(
                &mut cache_db,
                &sc.scope_key,
                sc.expected_shadow_gen,
                sc.expected_reinject_epoch,
                sc.expected_compact_epoch,
                plan.platform,
                sid,
            );
        }

        // 4. Atomically apply deferred meter updates ONLY within the matching `compact_epoch` without erasing newer observations.
        if plan.meter_commit.is_some() || plan.agy_pref_emitted_epoch.is_some() {
            let _ = update_meter_atomic(&mut cache_db, plan.platform, sid, |meter| {
                if let Some(ep) = plan.agy_pref_emitted_epoch.filter(|_| !null_sink) {
                    if meter.lifecycle_tracked && meter.compact_epoch == ep {
                        meter.agy_pref_emitted_epoch = Some(ep);
                    }
                }
                if let Some(ref mc) = plan.meter_commit {
                    match mc {
                        MeterCommitOp::ResetAfterInject {
                            expected_compact_epoch,
                            expected_transcript_generation,
                            expected_accumulated_tokens,
                            expected_tool_calls,
                            transcript_path,
                            transcript_bytes,
                            transcript_inode,
                            transcript_read_offset,
                            is_antigravity_jsonl,
                        } if meter.compact_epoch == *expected_compact_epoch => {
                            let same_generation =
                                meter.transcript_generation == *expected_transcript_generation;
                            let same_or_unset_path =
                                match (&meter.transcript_path, transcript_path) {
                                    (Some(cur), Some(exp)) => cur == exp,
                                    (Some(_), None) => false,
                                    _ => true,
                                };
                            let same_or_unset_ino = meter.transcript_ino == 0
                                || *transcript_inode == 0
                                || meter.transcript_ino == *transcript_inode;
                            if same_generation && same_or_unset_path && same_or_unset_ino {
                                if let Some(ref tp) = transcript_path {
                                    if !meter.baseline_initialized || meter.transcript_path.is_none() {
                                        meter.transcript_path = Some(tp.clone());
                                        meter.transcript_ino = *transcript_inode;
                                        meter.baseline_transcript_bytes = *transcript_bytes;
                                        meter.last_seen_transcript_bytes = *transcript_bytes;
                                        meter.baseline_initialized = true;
                                    } else {
                                        meter.baseline_transcript_bytes =
                                            meter.baseline_transcript_bytes.max(*transcript_bytes);
                                        meter.last_seen_transcript_bytes =
                                            meter.last_seen_transcript_bytes.max(*transcript_bytes);
                                        meter.baseline_initialized = true;
                                        if meter.transcript_ino == 0 {
                                            meter.transcript_ino = *transcript_inode;
                                        }
                                    }
                                }
                                if *is_antigravity_jsonl {
                                    meter.epoch_start_offset =
                                        meter.epoch_start_offset.max(*transcript_read_offset);
                                }
                                let rem_acc = meter
                                    .accumulated_tool_tokens
                                    .saturating_sub(*expected_accumulated_tokens);
                                let rem_calls =
                                    meter.tool_calls.saturating_sub(*expected_tool_calls);
                                meter.reset_epoch_counters();
                                meter.accumulated_tool_tokens = rem_acc;
                                meter.tool_calls = rem_calls;
                            }
                        }
                        MeterCommitOp::ApplyPreNudge {
                            expected_compact_epoch,
                            expected_transcript_generation,
                            transcript_path,
                            last_transcript_nudge_tokens,
                            last_nudge_tokens,
                            epoch_nudge_count,
                            last_nudge_ts,
                            high_water_warned_at_tokens,
                            accumulated_tool_tokens,
                        } if meter.compact_epoch == *expected_compact_epoch
                            && meter.transcript_generation == *expected_transcript_generation =>
                        {
                            if let Some(ref tp) = transcript_path {
                                if meter.transcript_path.is_none() {
                                    meter.transcript_path = Some(tp.clone());
                                }
                            }
                            meter.last_transcript_nudge_tokens =
                                meter.last_transcript_nudge_tokens.max(*last_transcript_nudge_tokens);
                            meter.last_nudge_tokens =
                                meter.last_nudge_tokens.max(*last_nudge_tokens);
                            meter.epoch_nudge_count =
                                meter.epoch_nudge_count.max(*epoch_nudge_count);
                            meter.last_nudge_ts = meter.last_nudge_ts.max(*last_nudge_ts);
                            meter.high_water_warned_at_tokens =
                                meter.high_water_warned_at_tokens.max(*high_water_warned_at_tokens);
                            meter.accumulated_tool_tokens =
                                meter.accumulated_tool_tokens.max(*accumulated_tool_tokens);
                        }
                        MeterCommitOp::ApplyToolNudge {
                            expected_compact_epoch,
                            last_tool_nudge_tokens,
                            last_nudge_tokens,
                            epoch_nudge_count,
                            last_nudge_ts,
                        } if meter.compact_epoch == *expected_compact_epoch => {
                            meter.last_tool_nudge_tokens =
                                meter.last_tool_nudge_tokens.max(*last_tool_nudge_tokens);
                            meter.last_nudge_tokens =
                                meter.last_nudge_tokens.max(*last_nudge_tokens);
                            meter.epoch_nudge_count =
                                meter.epoch_nudge_count.max(*epoch_nudge_count);
                            meter.last_nudge_ts = meter.last_nudge_ts.max(*last_nudge_ts);
                        }
                        _ => {}
                    }
                }
            });
        }
    }

    // 5. Preserve Memory shard delivery & telemetry recording
    for item in &plan.items {
        if item.text.trim().is_empty() {
            continue;
        }
        let repo_path = if item.repo.is_empty() {
            plan.default_repo.clone()
        } else {
            PathBuf::from(&item.repo)
        };
        if !item.delivered_shards.is_empty() && !null_sink {
            if let (Some(bound_ep), Some((resolved_platform, resolved_sid))) = (
                item.compact_epoch,
                resolve_delivery_scope_identity(
                    item.session_id.as_deref(),
                    Some(&item.platform),
                    &repo_path,
                ),
            ) {
                let target = BoundDeliveryTarget {
                    platform: resolved_platform,
                    session_id: resolved_sid,
                    compact_epoch: bound_ep,
                    explicit_epoch_override: false,
                };
                commit_bound_delivery_receipts(
                    storage,
                    &repo_path,
                    &item.delivered_shards,
                    &target,
                    &item.channel,
                );
            }
        }
        if !item.action.is_empty() && item.action != "hook_pending" {
            let mut meta = item
                .meta_extra
                .as_object()
                .cloned()
                .unwrap_or_default();
            meta.insert("output_bytes".to_string(), json!(item.text.len()));
            meta.insert(
                "output_tokens_est".to_string(),
                json!(estimate_tokens(&item.text)),
            );
            let _ = cache_db.record_telemetry_event(
                &item.skill,
                &item.action,
                true,
                &item.platform,
                "hook",
                Some(&repo_path.to_string_lossy()),
                &Value::Object(meta),
            );
        }
    }
}

#[cfg(test)]
mod memory_04c_tests {
    use super::*;
    use priornoesis_memory::{
        upsert_memory_shard_with_resolver, ShardKind, ShardScope, UpsertRequest,
    };
    use priornoesis_storage::StoragePaths;
    use std::io::{self, Write};
    use std::process::Command;

    struct FailingWriter;
    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "synthetic broken pipe"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "synthetic flush failure"))
        }
    }

    fn init_git(repo: &std::path::Path) {
        std::fs::create_dir_all(repo).unwrap();
        assert!(Command::new("git").args(["init", "-q"]).current_dir(repo).status().unwrap().success());
        assert!(Command::new("git").args(["config", "user.name", "Test"]).current_dir(repo).status().unwrap().success());
        assert!(Command::new("git").args(["config", "user.email", "test@example.com"]).current_dir(repo).status().unwrap().success());
        std::fs::write(repo.join("lib.rs"), "pub fn critical_fn() -> i32 { 1 }\npub fn other_fn() -> i32 { 2 }\n").unwrap();
        assert!(Command::new("git").args(["add", "-A"]).current_dir(repo).status().unwrap().success());
        assert!(Command::new("git").args(["commit", "-q", "-m", "init"]).current_dir(repo).status().unwrap().success());
    }

    #[test]
    fn memory_04c_p1_p2_p3_p4_p5_p7_antigravity_preference_gate_and_queue_continuity() {
        let tmp = tempfile::TempDir::new().unwrap();
        let data_dir = tmp.path().join("data");
        let cache_dir = tmp.path().join("cache");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();
        let repo = tmp.path().join("repo");
        init_git(&repo);
        let resolver = LegacyV1Resolver::new();
        let storage = StorageManager::from_paths(StoragePaths {
            config_dir: tmp.path().join("config"),
            data_dir: data_dir.clone(),
            cache_dir: cache_dir.clone(),
            backups_dir: tmp.path().join("backups"),
            migrations_dir: tmp.path().join("migrations"),
            graphs_dir: cache_dir.join("graphs"),
            state_db_file: data_dir.join("state.sqlite"),
            cache_db_file: cache_dir.join("cache.sqlite"),
        });
        let repo_s = repo.to_string_lossy().into_owned();
        let skey = priornoesis_core::git::resolve_store_context(&repo).store_key;

        // Seed cache DB with a tracked Antigravity session `agy_gate_1` at compact_epoch=0, agy_pref_emitted_epoch=None
        {
            let init_meter = priornoesis_anchor::meter::AdaptiveMeterState {
                lifecycle_tracked: true,
                ..Default::default()
            };
            let init_json = serde_json::to_string(&init_meter).unwrap();
            let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
            cdb.conn()
                .execute(
                    "INSERT INTO anchor_meters (host_session_key, platform, session_id, compact_epoch, lifecycle_tracked, last_compact_ts, meter_json, updated_at)
                     VALUES ('antigravity|agy_gate_1', 'antigravity', 'agy_gate_1', 0, 1, 0.0, ?1, 1.0)",
                    params![init_json],
                )
                .unwrap();
        }

        // P2: PreInvocation when state.sqlite is ABSENT -> silent AND does NOT create state.sqlite
        let pre0 = json!({
            "hook_event_name": "PreInvocation",
            "conversationId": "agy_gate_1",
            "cwd": repo_s,
            "prompt": "turn_0_absent"
        })
        .to_string();
        let mut sink0 = Vec::new();
        assert_eq!(
            dispatch_hook_to_writer_with_platform(&pre0, &storage, &resolver, Some("antigravity"), &mut sink0),
            HookEmitOutcome::EmittedAndCommitted
        );
        assert_eq!(String::from_utf8(sink0).unwrap().trim(), "{}");

        // P5: Even when tracked, empty/absent PreInvocation must NOT set agy_pref_emitted_epoch!
        {
            let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
            let meter_json: String = cdb
                .conn()
                .query_row(
                    "SELECT meter_json FROM anchor_meters WHERE host_session_key = 'antigravity|agy_gate_1'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let mv: serde_json::Value = serde_json::from_str(&meter_json).unwrap();
            assert!(mv["agy_pref_emitted_epoch"].is_null(), "absent/empty recall must NOT consume agy_pref_emitted_epoch");
        }

        // Insert Pref-A, a file-specific HIDDEN_INVARIANT on lib.rs::critical_fn, and an unrelated COSTLY_DEAD_END on lib.rs::other_fn
        let pref_a = upsert_memory_shard_with_resolver(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::OwnerPreference,
                statement: "Pref-A: always verify state mutations with compact offline tests".to_string(),
                anchors_raw: vec![],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::Repository),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            None,
            &resolver,
        )
        .unwrap();
        let _inv_lib = upsert_memory_shard_with_resolver(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::HiddenInvariant,
                statement: "Hidden invariant in critical_fn requires idempotent retry guards".to_string(),
                anchors_raw: vec![("lib.rs".to_string(), Some("critical_fn".to_string()))],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::Repository),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            None,
            &resolver,
        )
        .unwrap();

        // P5 Failing stdout writer: MUST return WriteFailed and record 0 receipts & 0 agy_pref_emitted_epoch
        let pre1_fail = json!({
            "hook_event_name": "PreInvocation",
            "conversationId": "agy_gate_1",
            "cwd": repo_s,
            "prompt": "turn_1_fail"
        })
        .to_string();
        let mut fw = FailingWriter;
        assert!(matches!(
            dispatch_hook_to_writer_with_platform(&pre1_fail, &storage, &resolver, Some("antigravity"), &mut fw),
            HookEmitOutcome::WriteFailed(_)
        ));
        {
            let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
            let cnt: i64 = cdb.conn().query_row("SELECT COUNT(*) FROM memory_seen_deliveries", [], |r| r.get(0)).unwrap();
            assert_eq!(cnt, 0, "failed write must commit 0 delivery receipts");
            let meter_json: String = cdb.conn().query_row(
                "SELECT meter_json FROM anchor_meters WHERE host_session_key = 'antigravity|agy_gate_1'",
                [],
                |r| r.get(0),
            ).unwrap();
            let mv: serde_json::Value = serde_json::from_str(&meter_json).unwrap();
            assert!(mv["agy_pref_emitted_epoch"].is_null(), "failed write must not mark agy_pref_emitted_epoch");
        }

        // P1 Immediate retry succeeds and emits Pref-A!
        let pre1_ok = json!({
            "hook_event_name": "PreInvocation",
            "conversationId": "agy_gate_1",
            "cwd": repo_s,
            "prompt": "turn_1_retry"
        })
        .to_string();
        let mut out1 = Vec::new();
        assert_eq!(
            dispatch_hook_to_writer_with_platform(&pre1_ok, &storage, &resolver, Some("antigravity"), &mut out1),
            HookEmitOutcome::EmittedAndCommitted
        );
        let out1_s = String::from_utf8(out1).unwrap();
        assert!(out1_s.contains("Pref-A: always verify state mutations"));

        // P3 Repeat PreInvocation with distinct payload in SAME epoch -> suppressed silently!
        let pre2_repeat = json!({
            "hook_event_name": "PreInvocation",
            "conversationId": "agy_gate_1",
            "cwd": repo_s,
            "prompt": "turn_2_repeat"
        })
        .to_string();
        let mut out2 = Vec::new();
        dispatch_hook_to_writer_with_platform(&pre2_repeat, &storage, &resolver, Some("antigravity"), &mut out2);
        assert_eq!(String::from_utf8(out2).unwrap().trim(), "{}");

        // P4 Add brand-new Pref-B mid-epoch -> next PreInvocation (distinct payload) MUST emit ONLY Pref-B!
        let _pref_b = upsert_memory_shard_with_resolver(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::OwnerPreference,
                statement: "Pref-B: never edit anchor runtime files during memory tasks".to_string(),
                anchors_raw: vec![],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::Repository),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            None,
            &resolver,
        )
        .unwrap();
        let pre3_new = json!({
            "hook_event_name": "PreInvocation",
            "conversationId": "agy_gate_1",
            "cwd": repo_s,
            "prompt": "turn_3_new_pref"
        })
        .to_string();
        let mut out3 = Vec::new();
        dispatch_hook_to_writer_with_platform(&pre3_new, &storage, &resolver, Some("antigravity"), &mut out3);
        let out3_s = String::from_utf8(out3).unwrap();
        assert!(out3_s.contains("Pref-B: never edit anchor runtime"), "mid-epoch new preference must emit");
        assert!(!out3_s.contains("Pref-A:"), "already-delivered Pref-A must stay suppressed");

        // P4 Materially mutate Pref-A statement in state.sqlite -> next PreInvocation MUST emit updated Pref-A while Pref-B stays suppressed!
        {
            let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
            sdb.conn()
                .execute(
                    "UPDATE memory_shards SET statement = 'Pref-A-v2: always verify mutations AND schema bounds cleanly' WHERE id = ?1",
                    params![&pref_a.shard.id],
                )
                .unwrap();
        }
        let pre4_mut = json!({
            "hook_event_name": "PreInvocation",
            "conversationId": "agy_gate_1",
            "cwd": repo_s,
            "prompt": "turn_4_modified_pref"
        })
        .to_string();
        let mut out4 = Vec::new();
        dispatch_hook_to_writer_with_platform(&pre4_mut, &storage, &resolver, Some("antigravity"), &mut out4);
        let out4_s = String::from_utf8(out4).unwrap();
        assert!(out4_s.contains("Pref-A-v2:"), "materially changed preference must emit");
        assert!(!out4_s.contains("Pref-B:"), "unchanged Pref-B must stay suppressed");

        // P5 Untracked Antigravity session `agy_untracked`: emits Pref-A-v2 + Pref-B cleanly, leaves agy_pref_emitted_epoch == None and 0 receipts!
        let pre_untr = json!({
            "hook_event_name": "PreInvocation",
            "conversationId": "agy_untracked",
            "cwd": repo_s,
            "prompt": "turn_untracked"
        })
        .to_string();
        let mut out_u = Vec::new();
        dispatch_hook_to_writer_with_platform(&pre_untr, &storage, &resolver, Some("antigravity"), &mut out_u);
        let out_u_s = String::from_utf8(out_u).unwrap();
        assert!(out_u_s.contains("Pref-A-v2:") && out_u_s.contains("Pref-B:"));
        {
            let scope_u = priornoesis_core::DeliveryScope {
                platform: Platform::Antigravity,
                store_key: skey.clone(),
                session_id: "agy_untracked".to_string(),
            }
            .scope_hash();
            let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
            let cnt: i64 = cdb
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1",
                    params![&scope_u],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(cnt, 0, "untracked session must keep fail-open with 0 receipts");
            let m_u: Option<String> = cdb
                .conn()
                .query_row(
                    "SELECT meter_json FROM anchor_meters WHERE host_session_key = 'antigravity|agy_untracked'",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .ok();
            if let Some(ref mj) = m_u {
                let mv: serde_json::Value = serde_json::from_str(mj).unwrap();
                assert!(mv["agy_pref_emitted_epoch"].is_null());
            }
        }

        // P1 + P2 PostToolUse -> queues file-specific lib.rs invariant on accessed file; unrelated file queues nothing
        let post_unrel = json!({
            "hook_event_name": "AfterTool",
            "conversationId": "agy_gate_1",
            "cwd": repo_s,
            "tool_name": "read_file",
            "tool_input": {"path": repo.join("unrelated.rs").to_string_lossy()}
        })
        .to_string();
        let mut out_pu = Vec::new();
        dispatch_hook_to_writer_with_platform(&post_unrel, &storage, &resolver, Some("antigravity"), &mut out_pu);
        let post_rel = json!({
            "hook_event_name": "AfterTool",
            "conversationId": "agy_gate_1",
            "cwd": repo_s,
            "tool_name": "read_file",
            "tool_input": {"path": repo.join("lib.rs").to_string_lossy()}
        })
        .to_string();
        let mut out_pr = Vec::new();
        dispatch_hook_to_writer_with_platform(&post_rel, &storage, &resolver, Some("antigravity"), &mut out_pr);

        let pre5_emit = json!({
            "hook_event_name": "PreInvocation",
            "conversationId": "agy_gate_1",
            "cwd": repo_s,
            "prompt": "turn_5_emit_queued_file"
        })
        .to_string();
        let mut out5 = Vec::new();
        dispatch_hook_to_writer_with_platform(&pre5_emit, &storage, &resolver, Some("antigravity"), &mut out5);
        assert!(String::from_utf8(out5).unwrap().contains("idempotent retry guards"));

        // P7: Queue an oversized pending Memory item (>16 refs -> hits max_queued_refs -> OmitUnavailable)
        // alongside a genuine pending Anchor item; verify Anchor item STILL emits while oversized Memory is preserved/omitted safely!
        {
            let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
            let oversized_refs: Vec<DeliveredShardRef> = (0..18)
                .map(|i| DeliveredShardRef {
                    id: format!("mem_over_{i}"),
                    store_key: skey.clone(),
                    state_sig: "dsig-v1:00000000000000000000000000000000".to_string(),
                    conflict_partners: vec![],
                })
                .collect();
            let oversized_item = PendingHookItem {
                text: "[Memory Recall] synthetic oversized item".to_string(),
                action: "hook_file_recall".to_string(),
                skill: "memory".to_string(),
                repo: repo_s.clone(),
                platform: "antigravity".to_string(),
                session_id: Some("agy_gate_1".to_string()),
                compact_epoch: Some(0),
                delivered_shards: oversized_refs,
                channel: "hook_file".to_string(),
                meta_extra: json!({}),
            };
            let anchor_item = PendingHookItem {
                text: "[Anchor Firewall] Keep logs redirected to /tmp".to_string(),
                action: "hook_anchor_nudge".to_string(),
                skill: "anchor".to_string(),
                repo: repo_s.clone(),
                platform: "antigravity".to_string(),
                session_id: Some("agy_gate_1".to_string()),
                compact_epoch: Some(0),
                delivered_shards: vec![],
                channel: "hook_nudge".to_string(),
                meta_extra: json!({"kind": "firewall"}),
            };
            let snap_now = git_snapshot(&repo, false);
            let bnd_real = AnchorScopeV2::session_private(
                Platform::Antigravity,
                &snap_now.repo_root,
                &snap_now.state_key,
                Some(&snap_now.branch),
                "agy_gate_1",
                None,
                None,
            )
            .unwrap()
            .boundary_digest();
            queue_agy_pending(
                &cdb,
                Platform::Antigravity,
                "agy_gate_1",
                &bnd_real,
                &[oversized_item, anchor_item],
            );
        }
        let pre6_p7 = json!({
            "hook_event_name": "PreInvocation",
            "conversationId": "agy_gate_1",
            "cwd": repo_s,
            "prompt": "turn_6_overbudget_queue"
        })
        .to_string();
        let mut out6 = Vec::new();
        dispatch_hook_to_writer_with_platform(&pre6_p7, &storage, &resolver, Some("antigravity"), &mut out6);
        let out6_s = String::from_utf8(out6).unwrap();
        assert!(out6_s.contains("[Anchor Firewall] Keep logs redirected"), "Anchor pending item must be preserved");
        assert!(!out6_s.contains("synthetic oversized item"), "over-budget Memory item must be conservatively omitted");
    }

    #[test]
    fn memory_04c_r1_antigravity_saturated_pref_pool_distinct_callback_payload() {
        let tmp = tempfile::TempDir::new().unwrap();
        let data_dir = tmp.path().join("data");
        let cache_dir = tmp.path().join("cache");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();
        let repo = tmp.path().join("repo");
        init_git(&repo);
        let resolver = LegacyV1Resolver::new();
        let storage = StorageManager::from_paths(StoragePaths {
            config_dir: tmp.path().join("config"),
            data_dir: data_dir.clone(),
            cache_dir: cache_dir.clone(),
            backups_dir: tmp.path().join("backups"),
            migrations_dir: tmp.path().join("migrations"),
            graphs_dir: cache_dir.join("graphs"),
            state_db_file: data_dir.join("state.sqlite"),
            cache_db_file: cache_dir.join("cache.sqlite"),
        });
        let repo_s = repo.to_string_lossy().into_owned();

        // Seed tracked Antigravity session `agy_sat_1` at compact_epoch=0
        {
            let init_meter = priornoesis_anchor::meter::AdaptiveMeterState {
                lifecycle_tracked: true,
                ..Default::default()
            };
            let init_json = serde_json::to_string(&init_meter).unwrap();
            let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
            cdb.conn()
                .execute(
                    "INSERT INTO anchor_meters (host_session_key, platform, session_id, compact_epoch, lifecycle_tracked, last_compact_ts, meter_json, updated_at)
                     VALUES ('antigravity|agy_sat_1', 'antigravity', 'agy_sat_1', 0, 1, 0.0, ?1, 1.0)",
                    params![init_json],
                )
                .unwrap();
        }

        // Insert 4 higher-ranked OWNER_PREFERENCE shards
        for i in 0..4 {
            upsert_memory_shard_with_resolver(
                &storage,
                &UpsertRequest {
                    repo_root: repo.clone(),
                    kind: ShardKind::OwnerPreference,
                    statement: format!("AGY-Pref-Top-{i:02}: always enforce locked offline builds"),
                    anchors_raw: vec![],
                    evidence: Some("user_explicit".to_string()),
                    explicit_supersedes: vec![],
                    scope: Some(ShardScope::Repository),
                    owner_confirmed: false,
                    trust_override: None,
                    skip_durability_gate: false,
                },
                None,
                &resolver,
            )
            .unwrap();
        }

        // Turn 1: emits initial 4 preferences (payload #1) and writes 4 receipts
        let pre1 = json!({
            "hook_event_name": "PreInvocation",
            "conversationId": "agy_sat_1",
            "cwd": repo_s,
            "prompt": "turn_1_emit_top4"
        })
        .to_string();
        let mut out1 = Vec::new();
        assert_eq!(
            dispatch_hook_to_writer_with_platform(&pre1, &storage, &resolver, Some("antigravity"), &mut out1),
            HookEmitOutcome::EmittedAndCommitted
        );
        let payload1 = String::from_utf8(out1).unwrap();
        assert!(payload1.contains("AGY-Pref-Top-00"));
        assert!(payload1.contains("AGY-Pref-Top-03"));

        // Turn 2: unchanged repeat is silent `{}`
        let pre2 = json!({
            "hook_event_name": "PreInvocation",
            "conversationId": "agy_sat_1",
            "cwd": repo_s,
            "prompt": "turn_2_repeat"
        })
        .to_string();
        let mut out2 = Vec::new();
        dispatch_hook_to_writer_with_platform(&pre2, &storage, &resolver, Some("antigravity"), &mut out2);
        assert_eq!(String::from_utf8(out2).unwrap().trim(), "{}");

        // Add 5th lower-ranked eligible unseen preference (aged 3 days so top 4 outrank it)
        let p5 = upsert_memory_shard_with_resolver(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::OwnerPreference,
                statement: "AGY-Pref-5th-Unseen: preserve conflict group atomicity".to_string(),
                anchors_raw: vec![],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::Repository),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            None,
            &resolver,
        )
        .unwrap();
        {
            let older_ts = priornoesis_core::now_unix_secs() - 3.0 * 86_400.0;
            let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
            sdb.conn()
                .execute(
                    "UPDATE memory_shards SET created_at = ?1, updated_at = ?1 WHERE id = ?2",
                    params![older_ts, &p5.shard.id],
                )
                .unwrap();
        }

        // Turn 3: MUST emit distinct payload #2 containing ONLY the unseen 5th pref + record its receipt
        let pre3 = json!({
            "hook_event_name": "PreInvocation",
            "conversationId": "agy_sat_1",
            "cwd": repo_s,
            "prompt": "turn_3_emit_5th"
        })
        .to_string();
        let mut out3 = Vec::new();
        assert_eq!(
            dispatch_hook_to_writer_with_platform(&pre3, &storage, &resolver, Some("antigravity"), &mut out3),
            HookEmitOutcome::EmittedAndCommitted
        );
        let payload3 = String::from_utf8(out3).unwrap();
        assert_ne!(payload3, payload1, "saturated pool must emit a distinct Antigravity callback payload");
        assert!(payload3.contains("AGY-Pref-5th-Unseen"));
        assert!(!payload3.contains("AGY-Pref-Top-00"));

        // Verify 5 receipts recorded and Turn 4 is silent again `{}`
        {
            let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
            let rec_cnt: i64 = cdb
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM memory_seen_deliveries WHERE shard_id = ?1",
                    params![&p5.shard.id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(rec_cnt, 1, "5th unseen pref must record 1 delivery receipt");
        }
        let pre4 = json!({
            "hook_event_name": "PreInvocation",
            "conversationId": "agy_sat_1",
            "cwd": repo_s,
            "prompt": "turn_4_silent"
        })
        .to_string();
        let mut out4 = Vec::new();
        dispatch_hook_to_writer_with_platform(&pre4, &storage, &resolver, Some("antigravity"), &mut out4);
        assert_eq!(String::from_utf8(out4).unwrap().trim(), "{}");
    }

    #[test]
    fn memory_05a_c1_c6_queued_disclosure_boundaries_and_outbound_policy_distinction() {
        use priornoesis_core::policy::evaluate_outbound_policy_with_policy_file;
        use priornoesis_memory::{
            prepare_hook_file_recall, recall_shards_with_resolver, RecallQuery,
        };

        let tmp = tempfile::TempDir::new().unwrap();
        let data_dir = tmp.path().join("data");
        let cache_dir = tmp.path().join("cache");
        let config_dir = tmp.path().join("config");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&config_dir).unwrap();

        let repo_a = tmp.path().join("repo_a");
        let repo_b = tmp.path().join("repo_b");
        init_git(&repo_a);
        init_git(&repo_b);
        let resolver = LegacyV1Resolver::new();
        let paths = StoragePaths {
            config_dir: config_dir.clone(),
            data_dir: data_dir.clone(),
            cache_dir: cache_dir.clone(),
            backups_dir: tmp.path().join("backups"),
            migrations_dir: tmp.path().join("migrations"),
            graphs_dir: cache_dir.join("graphs"),
            state_db_file: data_dir.join("state.sqlite"),
            cache_db_file: cache_dir.join("cache.sqlite"),
        };
        let storage = StorageManager::from_paths(paths.clone());

        let shard_a = upsert_memory_shard_with_resolver(
            &storage,
            &UpsertRequest {
                repo_root: repo_a.clone(),
                kind: ShardKind::HiddenInvariant,
                statement: "Repo-A critical_fn must keep deterministic lock ordering".to_string(),
                anchors_raw: vec![("lib.rs".to_string(), Some("critical_fn".to_string()))],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::Repository),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            None,
            &resolver,
        )
        .unwrap();
        let _shard_b = upsert_memory_shard_with_resolver(
            &storage,
            &UpsertRequest {
                repo_root: repo_b.clone(),
                kind: ShardKind::HiddenInvariant,
                statement: "Repo-B critical_fn is completely separate domain secret".to_string(),
                anchors_raw: vec![("lib.rs".to_string(), Some("critical_fn".to_string()))],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::Repository),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            None,
            &resolver,
        )
        .unwrap();

        let repo_a_s = repo_a.to_string_lossy().into_owned();
        let repo_b_s = repo_b.to_string_lossy().into_owned();

        // Seed tracked Antigravity session `agy_c_1`
        {
            let init_meter = priornoesis_anchor::meter::AdaptiveMeterState {
                lifecycle_tracked: true,
                ..Default::default()
            };
            let init_json = serde_json::to_string(&init_meter).unwrap();
            let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
            cdb.conn()
                .execute(
                    "INSERT INTO anchor_meters (host_session_key, platform, session_id, compact_epoch, lifecycle_tracked, last_compact_ts, meter_json, updated_at)
                     VALUES ('antigravity|agy_c_1', 'antigravity', 'agy_c_1', 0, 1, 0.0, ?1, 1.0)",
                    params![init_json],
                )
                .unwrap();
        }

        // Compute live boundary digest for repo_a via PostToolUse queuing
        let post_a = json!({
            "hook_event_name": "PostToolUse",
            "conversationId": "agy_c_1",
            "cwd": repo_a_s,
            "tool_name": "read_file",
            "tool_input": {"path": repo_a.join("lib.rs").to_string_lossy()},
            "tool_response": {"ok": true}
        })
        .to_string();
        let mut sink_post = Vec::new();
        dispatch_hook_to_writer_with_platform(&post_a, &storage, &resolver, Some("antigravity"), &mut sink_post);
        assert_eq!(String::from_utf8(sink_post).unwrap().trim(), "{}");

        // C5: Prepared emission WITHOUT commit_emitted (simulating failed stdout write / broken pipe)
        // must write 0 receipts and keep the pending queue item intact!
        let pre_fail = json!({
            "hook_event_name": "PreInvocation",
            "conversationId": "agy_c_1",
            "cwd": repo_a_s,
            "prompt": "c5_broken_pipe"
        })
        .to_string();
        let mut bad_writer = FailingWriter;
        assert!(matches!(
            dispatch_hook_to_writer_with_platform(
                &pre_fail,
                &storage,
                &resolver,
                Some("antigravity"),
                &mut bad_writer
            ),
            HookEmitOutcome::WriteFailed(_)
        ));
        {
            let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
            let cnt_rec: i64 = cdb
                .conn()
                .query_row("SELECT COUNT(*) FROM memory_seen_deliveries", [], |r| r.get(0))
                .unwrap();
            let cnt_q: i64 = cdb
                .conn()
                .query_row("SELECT COUNT(*) FROM hook_pending_queue", [], |r| r.get(0))
                .unwrap();
            assert_eq!(cnt_rec, 0, "C5 failed stdout write must persist 0 receipts");
            assert!(cnt_q >= 1, "C5 failed stdout write must preserve queued item");
        }

        // Capture live boundary_digest from queued row, then clear & re-test boundaries cleanly
        let live_bnd: String = {
            let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
            cdb.conn()
                .query_row(
                    "SELECT boundary_digest FROM hook_pending_queue WHERE host_session_key = 'antigravity|agy_c_1' LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert!(!live_bnd.is_empty());

        // C1: Subsequent PreInvocation on matching repo_a/session/boundary emits queued Memory & commits 1 receipt
        let pre_ok = json!({
            "hook_event_name": "PreInvocation",
            "conversationId": "agy_c_1",
            "cwd": repo_a_s,
            "prompt": "c1_emit_ok"
        })
        .to_string();
        let mut out_ok = Vec::new();
        assert_eq!(
            dispatch_hook_to_writer_with_platform(&pre_ok, &storage, &resolver, Some("antigravity"), &mut out_ok),
            HookEmitOutcome::EmittedAndCommitted
        );
        let payload_c1 = String::from_utf8(out_ok).unwrap();
        assert!(payload_c1.contains("Repo-A critical_fn"), "C1 must emit matching queued Memory");
        {
            let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
            let cnt_rec: i64 = cdb
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM memory_seen_deliveries WHERE shard_id = ?1",
                    params![&shard_a.shard.id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(cnt_rec, 1);
            cdb.conn()
                .execute("DELETE FROM memory_seen_deliveries", [])
                .unwrap();
        }

        // Prepare fresh Anchor + valid Memory + legacy empty-boundary Memory + foreign-repo Memory queue rows (C2, C3, C4)
        let rec_a = prepare_hook_file_recall(
            &storage,
            &repo_a,
            &[repo_a.join("lib.rs")],
            Some("agy_c_1"),
            Some("antigravity"),
            false,
        );
        let rec_b = prepare_hook_file_recall(
            &storage,
            &repo_b,
            &[repo_b.join("lib.rs")],
            Some("agy_c_1"),
            Some("antigravity"),
            false,
        );
        assert_eq!(rec_a.delivered_shards.len(), 1);
        assert_eq!(rec_b.delivered_shards.len(), 1);

        {
            let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
            cdb.conn().execute("DELETE FROM hook_pending_queue", []).unwrap();
            let now = now_unix_secs();

            // Helper to insert queue rows directly
            let ins = |item: PendingHookItem, bnd: &str, nonce: &str| {
                let raw = serde_json::to_string(&item).unwrap();
                let th = framed_blake3_hex(&[(b"T", item.text.as_bytes())]);
                cdb.conn()
                    .execute(
                        "INSERT INTO hook_pending_queue
                         (host_session_key, item_json, created_at, expires_at, boundary_digest, text_hash, item_nonce)
                         VALUES ('antigravity|agy_c_1', ?1, ?2, ?3, ?4, ?5, ?6)",
                        params![raw, now, now + 3600.0, bnd, th, nonce],
                    )
                    .unwrap();
            };

            // (i) Unrelated valid Anchor nudge item (C4 continuity)
            ins(
                PendingHookItem {
                    text: "[Anchor Preserved] C4 Anchor checkpoint reminder".to_string(),
                    action: "hook_anchor_nudge".to_string(),
                    skill: "anchor".to_string(),
                    repo: repo_a_s.clone(),
                    platform: "antigravity".to_string(),
                    session_id: Some("agy_c_1".to_string()),
                    compact_epoch: Some(0),
                    delivered_shards: Vec::new(),
                    channel: "hook_nudge".to_string(),
                    meta_extra: json!({}),
                },
                &live_bnd,
                "nonce_anchor_c4",
            );

            // (ii) Legacy Memory item with EMPTY boundary_digest (C3 MUST fail closed even with repo_a!)
            ins(
                PendingHookItem {
                    text: "[LEAK_EMPTY_BOUNDARY] Legacy empty boundary must never emit".to_string(),
                    action: "hook_file_recall".to_string(),
                    skill: "memory".to_string(),
                    repo: repo_a_s.clone(),
                    platform: "antigravity".to_string(),
                    session_id: Some("agy_c_1".to_string()),
                    compact_epoch: Some(0),
                    delivered_shards: rec_a.delivered_shards.clone(),
                    channel: "hook_file".to_string(),
                    meta_extra: json!({}),
                },
                "",
                "nonce_empty_bnd_c3",
            );

            // (iii) Tampered foreign-repo Memory item with live_bnd but foreign item.repo=repo_b (C2 MUST block!)
            ins(
                PendingHookItem {
                    text: "[LEAK_FOREIGN_REPO] Foreign repo_b item must never emit".to_string(),
                    action: "hook_file_recall".to_string(),
                    skill: "memory".to_string(),
                    repo: repo_b_s.clone(),
                    platform: "antigravity".to_string(),
                    session_id: Some("agy_c_1".to_string()),
                    compact_epoch: Some(0),
                    delivered_shards: rec_b.delivered_shards.clone(),
                    channel: "hook_file".to_string(),
                    meta_extra: json!({}),
                },
                &live_bnd,
                "nonce_foreign_repo_c2",
            );

            // (iv) Valid Memory item for live repo_a with matching live_bnd (C4 continuity)
            ins(
                PendingHookItem {
                    text: rec_a.banner.clone(),
                    action: "hook_file_recall".to_string(),
                    skill: "memory".to_string(),
                    repo: repo_a_s.clone(),
                    platform: "antigravity".to_string(),
                    session_id: Some("agy_c_1".to_string()),
                    compact_epoch: Some(0),
                    delivered_shards: rec_a.delivered_shards.clone(),
                    channel: "hook_file".to_string(),
                    meta_extra: json!({}),
                },
                &live_bnd,
                "nonce_valid_mem_c4",
            );
        }

        // Dispatch on live repo_a -> Anchor (C4) + valid repo_a Memory emit; legacy empty-boundary (C3) & foreign-repo (C2) blocked!
        let pre_c2_c4 = json!({
            "hook_event_name": "PreInvocation",
            "conversationId": "agy_c_1",
            "cwd": repo_a_s,
            "prompt": "c2_c3_c4_check"
        })
        .to_string();
        let mut out_c2_c4 = Vec::new();
        assert_eq!(
            dispatch_hook_to_writer_with_platform(&pre_c2_c4, &storage, &resolver, Some("antigravity"), &mut out_c2_c4),
            HookEmitOutcome::EmittedAndCommitted
        );
        let txt_c2_c4 = String::from_utf8(out_c2_c4).unwrap();
        assert!(txt_c2_c4.contains("C4 Anchor checkpoint reminder"));
        assert!(txt_c2_c4.contains("Repo-A critical_fn"));
        assert!(!txt_c2_c4.contains("LEAK_EMPTY_BOUNDARY"));
        assert!(!txt_c2_c4.contains("LEAK_FOREIGN_REPO"));
        assert!(!txt_c2_c4.contains("Repo-B critical_fn"));

        // Verify 0 receipts created for repo_b foreign shard, and foreign item discarded cleanly from queue
        {
            let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
            let cnt_b: i64 = cdb
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM memory_seen_deliveries WHERE shard_id = ?1",
                    params![&rec_b.delivered_shards[0].id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(cnt_b, 0, "C2 foreign repo shard must create 0 receipts");
            let rem_foreign: i64 = cdb
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM hook_pending_queue WHERE item_nonce = 'nonce_foreign_repo_c2'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(rem_foreign, 0, "foreign-repo queue row must be cleanly discarded");
        }

        // C2 branch change boundary: switch branch on repo_a, insert matching repo_a item under old_bnd, dispatch -> must NOT emit!
        {
            let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
            cdb.conn().execute("DELETE FROM memory_seen_deliveries", []).unwrap();
            let now = now_unix_secs();
            let item = PendingHookItem {
                text: "[BRANCH_MISMATCH_LEAK] Old branch item".to_string(),
                action: "hook_file_recall".to_string(),
                skill: "memory".to_string(),
                repo: repo_a_s.clone(),
                platform: "antigravity".to_string(),
                session_id: Some("agy_c_1".to_string()),
                compact_epoch: Some(0),
                delivered_shards: rec_a.delivered_shards.clone(),
                channel: "hook_file".to_string(),
                meta_extra: json!({}),
            };
            let raw = serde_json::to_string(&item).unwrap();
            let th = framed_blake3_hex(&[(b"T", item.text.as_bytes())]);
            cdb.conn()
                .execute(
                    "INSERT INTO hook_pending_queue
                     (host_session_key, item_json, created_at, expires_at, boundary_digest, text_hash, item_nonce)
                     VALUES ('antigravity|agy_c_1', ?1, ?2, ?3, ?4, ?5, 'nonce_old_branch')",
                    params![raw, now, now + 3600.0, &live_bnd, th],
                )
                .unwrap();
        }
        assert!(Command::new("git").args(["checkout", "-q", "-b", "feat/boundary-switch"]).current_dir(&repo_a).status().unwrap().success());
        let pre_br = json!({
            "hook_event_name": "PreInvocation",
            "conversationId": "agy_c_1",
            "cwd": repo_a_s,
            "prompt": "c2_branch_changed"
        })
        .to_string();
        let mut out_br = Vec::new();
        dispatch_hook_to_writer_with_platform(&pre_br, &storage, &resolver, Some("antigravity"), &mut out_br);
        let txt_br = String::from_utf8(out_br).unwrap();
        assert!(!txt_br.contains("BRANCH_MISMATCH_LEAK"));

        // C3 unavailable state.sqlite -> omits conservatively (0 emission, 0 receipts)
        std::fs::remove_file(&paths.state_db_file).unwrap();
        let pre_unavail = json!({
            "hook_event_name": "PreInvocation",
            "conversationId": "agy_c_1",
            "cwd": repo_a_s,
            "prompt": "c3_state_absent"
        })
        .to_string();
        let mut out_unavail = Vec::new();
        dispatch_hook_to_writer_with_platform(&pre_unavail, &storage, &resolver, Some("antigravity"), &mut out_unavail);
        assert_eq!(String::from_utf8(out_unavail).unwrap().trim(), "{}");

        // C6: Outbound semantic provider policy (`network_ceiling=offline` / `.jevpolicy.json` `network=offline`)
        // blocks external outbound provider calls (`PolicyBlocked=14`), distinct from local `$0` hook delivery & recall_shards.
        let policy_path = config_dir.join("policy.json");
        std::fs::write(
            &policy_path,
            r#"{"version":1,"default_unconfigured_repo":"offline","network_ceiling":"offline","allow_repo_exceptions":false}"#,
        )
        .unwrap();
        std::fs::write(
            repo_a.join(".jevpolicy.json"),
            r#"{"version":1,"network":"offline"}"#,
        )
        .unwrap();
        let out_pol = evaluate_outbound_policy_with_policy_file(
            &policy_path,
            Some(std::slice::from_ref(&repo_a)),
            None,
            true,
            false,
        );
        assert!(out_pol.is_err(), "C6 outbound provider call must be PolicyBlocked offline");
        assert_eq!(out_pol.unwrap_err().exit_code(), priornoesis_core::ExitCode::PolicyBlocked);
        // Meanwhile local hook recall on a valid repo still works offline!
        let shard_a_rec = upsert_memory_shard_with_resolver(
            &storage,
            &UpsertRequest {
                repo_root: repo_a.clone(),
                kind: ShardKind::HiddenInvariant,
                statement: "Local $0 recall remains operational when outbound policy is offline".to_string(),
                anchors_raw: vec![("lib.rs".to_string(), Some("critical_fn".to_string()))],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::Repository),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            None,
            &resolver,
        )
        .unwrap();
        let local_hook = prepare_hook_file_recall(
            &storage,
            &repo_a,
            &[repo_a.join("lib.rs")],
            Some("agy_c6"),
            Some("claude"),
            false,
        );
        assert!(
            local_hook.delivered_shards.iter().any(|d| d.id == shard_a_rec.shard.id),
            "C6 local hook delivery must remain unaffected by outbound offline provider policy"
        );
        let explicit_rec = recall_shards_with_resolver(
            &storage,
            &RecallQuery {
                repo_root: repo_a.clone(),
                primary_files: std::collections::HashMap::from([(
                    "lib.rs".to_string(),
                    std::collections::HashSet::from(["critical_fn".to_string()]),
                )]),
                limit: 10,
                ..Default::default()
            },
            &resolver,
        )
        .unwrap();
        assert_eq!(explicit_rec.len(), 1);
    }
}

