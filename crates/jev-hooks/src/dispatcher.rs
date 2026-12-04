use crate::adapters::{detect_hook_host, format_hook_response, normalize_lifecycle_event, HookHost};
use crate::NormalizedEventType;
use jev_anchor::capsule::format_drift_banner_checked;
use jev_anchor::meter::{evaluate_pre_invocation_nudge, next_nudge_delta, NudgeDecision};
use jev_anchor::shadow::{
    extract_accessed_file_paths, extract_tool_name_and_args, extract_tool_output_chars,
    has_shadow_state_for_scope, render_shadow_capsule_checked, update_shadow_and_check_milestone,
};
use jev_anchor::store::{
    commit_capsule_emitted_cas, load_meter, load_shadow_state, mark_capsule_needs_reinject,
    resolve_anchor_lookup, save_meter, save_shadow_state, AnchorLookupResult,
};
use jev_anchor::transcript::{
    detect_live_transcript_bytes, scan_antigravity_transcript, transcript_delta_tokens,
};
use jev_anchor::{NUDGE_COOLDOWN_SECONDS, SINGLE_TOOL_FLOOD_TOKENS};
use jev_core::git::{find_nearest_git_root, git_snapshot};
use jev_core::session::{resolve_session_identity_with_mode, ResolveMode};
use jev_core::{
    estimate_tokens, framed_blake3_hex, now_unix_secs, AnchorScopeKind, AnchorScopeV2,
    HostSessionKey, Platform,
};
use jev_memory::recall::{
    mark_shards_delivered, prepare_hook_file_recall_with_resolver,
    prepare_hook_session_recall_with_resolver, DeliveredShardRef,
};
use jev_memory::{AnchorResolver, LegacyV1Resolver};
use jev_storage::{CacheDb, LockWaitBudget, StorageManager};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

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

#[derive(Debug, Clone)]
pub struct CapsuleCommitOp {
    pub scope_key: String,
    pub expected_revision: i64,
    pub expected_save_nonce: String,
    pub recipient_session_id: String,
}

#[derive(Debug, Clone)]
pub struct ShadowCommitOp {
    pub scope_key: String,
    pub expected_updated_at: f64,
}

#[derive(Debug, Clone)]
pub enum MeterCommitOp {
    ResetAfterInject {
        transcript_path: Option<String>,
        transcript_bytes: u64,
    },
    ApplyPreNudge {
        transcript_path: Option<String>,
        last_transcript_nudge_tokens: i64,
        last_nudge_tokens: i64,
        epoch_nudge_count: i64,
        last_nudge_ts: f64,
        high_water_warned_at_tokens: i64,
        accumulated_tool_tokens: i64,
    },
    ApplyToolNudge {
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
    pub session_id: String,
    pub agy_pref_emitted_epoch: Option<i64>,
    pub popped_pending_row_ids: Vec<i64>,
    pub capsule_commit: Option<CapsuleCommitOp>,
    pub shadow_commit: Option<ShadowCommitOp>,
    pub meter_commit: Option<MeterCommitOp>,
    pub is_silent: bool,
    pub event_name: String,
}

#[derive(Debug, Clone)]
pub struct HookPreparedOutput {
    pub stdout_json: String,
    pub commit_plan: Option<HookCommitPlan>,
}

fn is_duplicate_hook_call(
    cache_db: &CacheDb,
    platform: Platform,
    session_id: &str,
    task_id: Option<&str>,
    role: Option<&str>,
    event_name: &str,
    raw_stdin: &str,
) -> bool {
    let now = now_unix_secs();
    let sig_full = framed_blake3_hex(&[
        (b"DOM", b"HOOK_DEDUP_V2"),
        (b"PLAT", platform.as_str().as_bytes()),
        (b"SESS", session_id.as_bytes()),
        (b"TASK_P", if task_id.is_some() { b"1" } else { b"0" }),
        (b"TASK", task_id.unwrap_or("").as_bytes()),
        (b"ROLE_P", if role.is_some() { b"1" } else { b"0" }),
        (b"ROLE", role.unwrap_or("").as_bytes()),
        (b"EV", event_name.as_bytes()),
        (b"RAW", raw_stdin.as_bytes()),
    ]);
    let sig = &sig_full[..20];

    let _ = cache_db
        .conn()
        .execute("DELETE FROM hook_dedup WHERE (?1 - created_at) >= 2.5", params![now]);

    let exists: Option<f64> = cache_db
        .conn()
        .query_row(
            "SELECT created_at FROM hook_dedup WHERE sig_hash = ?1",
            params![sig],
            |r| r.get(0),
        )
        .ok();
    if let Some(ts) = exists {
        if (now - ts) < 2.5 {
            return true;
        }
    }
    let _ = cache_db.conn().execute(
        "INSERT INTO hook_dedup (sig_hash, created_at) VALUES (?1, ?2)
         ON CONFLICT(sig_hash) DO UPDATE SET created_at = excluded.created_at",
        params![sig, now],
    );
    false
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
        if let Ok(json_s) = serde_json::to_string(it) {
            let _ = cache_db.conn().execute(
                "INSERT OR IGNORE INTO hook_pending_queue (host_session_key, text_hash, item_json, boundary_digest, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![&hkey, thash, json_s, boundary_digest, now, expires],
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

/// Strictly read-only peek for pending Antigravity items matching the current boundary (`D5`).
/// Deletion happens ONLY inside `commit_emitted` after stdout flush succeeds.
fn peek_agy_pending(
    cache_db: &CacheDb,
    platform: Platform,
    session_id: &str,
    boundary_digest: &str,
    current_repo: &str,
) -> Vec<(i64, PendingHookItem)> {
    let hkey = HostSessionKey::new(platform, session_id).storage_key();
    let now = now_unix_secs();
    let mut out = Vec::new();
    if let Ok(mut stmt) = cache_db.conn().prepare(
        "SELECT id, item_json, expires_at, boundary_digest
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
            ))
        }) {
            for (row_id, raw_json, exp, b_dig) in rows.flatten() {
                if exp <= now {
                    continue;
                }
                let Ok(item) = serde_json::from_str::<PendingHookItem>(&raw_json) else {
                    continue;
                };
                if item.text.trim().is_empty() {
                    continue;
                }
                let boundary_matches = if !b_dig.is_empty() {
                    b_dig == boundary_digest
                } else {
                    // Legacy pre-v3 queue rows: fail closed for Anchor items, scope Memory by repo.
                    item.skill != "anchor" && item.repo == current_repo
                };
                if boundary_matches {
                    out.push((row_id, item));
                }
            }
        }
    }
    out
}

fn resolve_workspace_root_from_hint(hint: Option<&str>) -> PathBuf {
    let raw = hint
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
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
    find_nearest_git_root(&canon).unwrap_or(canon)
}

pub fn prepare_hook_response(raw_stdin: &str, storage: &StorageManager) -> HookPreparedOutput {
    let resolver = LegacyV1Resolver::new();
    prepare_hook_response_with_resolver(raw_stdin, storage, &resolver)
}

pub fn prepare_hook_response_with_resolver(
    raw_stdin: &str,
    storage: &StorageManager,
    resolver: &dyn AnchorResolver,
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

    let host = detect_hook_host(&payload);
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
    let root = resolve_workspace_root_from_hint(ws_hint);
    let ident = resolve_session_identity_with_mode(
        None,
        None,
        None,
        None,
        Some(&payload),
        Some(&root),
        ResolveMode::HookPayload,
    );

    // Fail closed (`Case 5`): missing, `"default"`, or conflicting session identity
    // must remain completely silent and never read/write `"default"` pending queues or capsules.
    if ident.identity_conflict || ident.session_id.is_none() {
        return HookPreparedOutput {
            stdout_json: "{}".to_string(),
            commit_plan: None,
        };
    }
    let session_id = ident.session_id.clone().unwrap();

    // Fail-open on cache.sqlite lock contention (>25ms budget)
    let Ok(cache_db) = storage.open_cache_db(LockWaitBudget::DEFAULT_SILENT_HOOK) else {
        return HookPreparedOutput {
            stdout_json: "{}".to_string(),
            commit_plan: None,
        };
    };

    if is_duplicate_hook_call(
        &cache_db,
        ident.platform,
        &session_id,
        ident.task_id.as_deref(),
        ident.role.as_deref(),
        &event_name,
        raw_stdin,
    ) {
        return HookPreparedOutput {
            stdout_json: "{}".to_string(),
            commit_plan: None,
        };
    }

    // Hot-path: avoid running `git status --porcelain` on every hook! Use gix-discover/gix-ref only.
    let snap = git_snapshot(&root, false);
    let norm_type = normalize_lifecycle_event(&event_name, &payload);
    let session_scope = AnchorScopeV2::session_private(
        ident.platform,
        &snap.repo_root,
        &snap.state_key,
        Some(&snap.branch),
        &session_id,
        ident.task_id.as_deref(),
        ident.role.as_deref(),
    )
    .expect("verified non-empty non-default session_id");
    let scope_key = session_scope.scope_hash();
    let boundary_digest = session_scope.boundary_digest();

    let mut shadow_state = load_shadow_state(&cache_db, &scope_key);
    let mut active_subrepos = HashSet::new();
    if !snap.is_direct_git && !snap.sub_repos.is_empty() {
        for sr in &snap.sub_repos {
            if let Some(info) = shadow_state.shadow_touched_subrepos.get(&sr.name) {
                if info.branch == sr.branch {
                    active_subrepos.insert(sr.name.clone());
                }
            }
        }
    }

    let state_db_res = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL);
    let state_db_arg = state_db_res
        .as_ref()
        .map_err(|e| e.to_string());
    let state_db_for_lookup = match state_db_arg {
        Ok(db) => Ok(db),
        Err(ref msg) => Err(msg.as_str()),
    };
    let lookup = resolve_anchor_lookup(
        state_db_for_lookup,
        &root,
        &snap,
        ident.platform,
        ident.task_id.as_deref(),
        Some(session_id.as_str()),
        ident.role.as_deref(),
        ident.identity_conflict,
        true,
        (!active_subrepos.is_empty()).then_some(&active_subrepos),
    );

    let mut meter = load_meter(&cache_db, ident.platform, &session_id);
    let t_path_hint = payload
        .get("transcriptPath")
        .or_else(|| payload.get("transcript_path"))
        .and_then(|v| v.as_str());
    let (t_path, t_bytes) = detect_live_transcript_bytes(t_path_hint, Some(session_id.as_str()), false);

    if matches!(
        norm_type,
        NormalizedEventType::CompactBefore | NormalizedEventType::CompactAfter
    ) || t_path.is_some()
        || meter.transcript_path.is_some()
        || host == HookHost::StandardHook
    {
        let need_init = !meter.lifecycle_tracked;
        meter.lifecycle_tracked = true;
        if meter.transcript_path.is_none() {
            meter.transcript_path = t_path.clone();
        }
        if need_init {
            let _ = save_meter(&cache_db, ident.platform, &session_id, &meter);
        }
    }

    let now = now_unix_secs();

    // 1. Explicit compaction lifecycle events
    if matches!(
        norm_type,
        NormalizedEventType::CompactBefore | NormalizedEventType::CompactAfter
    ) {
        meter.lifecycle_tracked = true;
        let dedup_win = if norm_type == NormalizedEventType::CompactAfter {
            5.0
        } else {
            0.0
        };
        meter.bump_compact_epoch(now, dedup_win);
        match lookup {
            AnchorLookupResult::FoundEligible { ref record, .. } => {
                if let Ok(ref sdb) = state_db_res {
                    let _ = mark_capsule_needs_reinject(
                        sdb,
                        &record.scope_key,
                        record.revision,
                        &record.save_nonce,
                    );
                }
            }
            AnchorLookupResult::ConfirmedAbsent => {
                if has_shadow_state_for_scope(&shadow_state, Some(&snap), &session_scope) {
                    shadow_state.shadow_needs_reinject = true;
                    let _ = save_shadow_state(&cache_db, &scope_key, &shadow_state);
                }
            }
            AnchorLookupResult::Ineligible {
                expired_record: Some(ref exp),
                ..
            } => {
                if shadow_state.shadow_updated_at > exp.saved_at
                    && has_shadow_state_for_scope(&shadow_state, Some(&snap), &session_scope)
                {
                    shadow_state.shadow_needs_reinject = true;
                    let _ = save_shadow_state(&cache_db, &scope_key, &shadow_state);
                }
            }
            AnchorLookupResult::UnavailableOrUnreadable { .. }
            | AnchorLookupResult::Ambiguous { .. }
            | AnchorLookupResult::Ineligible {
                expired_record: None, ..
            } => {}
        }
        meter.reset_epoch_counters();
        let _ = save_meter(&cache_db, ident.platform, &session_id, &meter);
        return HookPreparedOutput {
            stdout_json: "{}".to_string(),
            commit_plan: None,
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
        let mut popped_pending_row_ids: Vec<i64> = Vec::new();
        let current_repo_str = root.to_string_lossy().into_owned();

        if host == HookHost::Antigravity
            && matches!(event_name.as_str(), "PreInvocation" | "SessionStart")
        {
            for (row_id, item) in peek_agy_pending(
                &cache_db,
                ident.platform,
                &session_id,
                &boundary_digest,
                &current_repo_str,
            ) {
                popped_pending_row_ids.push(row_id);
                emit_items.push(item);
            }
        }

        let mut new_compact_event = false;
        let is_agy_jsonl = t_path
            .as_deref()
            .map(|p| p.ends_with(".jsonl") && Path::new(p).is_file())
            .unwrap_or(false);
        let mut shrunk_after_compact = false;
        let t_toks: i64;

        if is_agy_jsonl {
            let scan = scan_antigravity_transcript(Path::new(t_path.as_ref().unwrap()), &mut meter);
            new_compact_event = scan.new_compact_detected;
            t_toks = ((scan.post_compact_growth_bytes as f64) / 4.0).round() as i64;
        } else {
            let prev_path = meter.transcript_path.as_deref();
            let prev_bytes = meter.last_seen_transcript_bytes.max(meter.baseline_transcript_bytes);
            shrunk_after_compact = t_path.is_some()
                && prev_path == t_path.as_deref()
                && prev_bytes >= 32_000
                && t_bytes > 0
                && t_bytes < ((prev_bytes as f64) * 0.65) as u64;
            if let Some(ref tp) = t_path {
                if meter.transcript_path.is_none() {
                    meter.transcript_path = Some(tp.clone());
                    meter.baseline_transcript_bytes = t_bytes;
                }
                meter.last_seen_transcript_bytes = t_bytes;
            }
            t_toks = transcript_delta_tokens(&meter, t_path.as_deref(), t_bytes);
        }

        if new_compact_event || shrunk_after_compact {
            meter.bump_compact_epoch(now, 5.0);
        }
        // Save passive observation progress (read_offset, usage, compact_epoch) without touching delivery markers.
        let _ = save_meter(&cache_db, ident.platform, &session_id, &meter);

        let mut capsule_commit: Option<CapsuleCommitOp> = None;
        let mut shadow_commit: Option<ShadowCommitOp> = None;
        let mut meter_commit: Option<MeterCommitOp> = None;

        let mut injected_capsule = false;
        let mut shadow_fallback_allowed = false;

        match lookup {
            AnchorLookupResult::FoundEligible {
                record,
                compare_snap,
            } => {
                let is_fresh = !record.capsule.goal.is_empty() && record.is_fresh_at(now);
                let is_unconsumed_targeted = record.scope_kind == AnchorScopeKind::TargetedHandoff
                    && !record.injected_sessions.contains(&session_id);
                let should_inject = is_fresh
                    && (record.needs_reinject
                        || new_compact_event
                        || shrunk_after_compact
                        || norm_type == NormalizedEventType::SessionResume
                        || is_unconsumed_targeted
                        || (event_name == "SessionStart"
                            && !record.injected_sessions.contains(&session_id)));
                if should_inject {
                    injected_capsule = true;
                    capsule_commit = Some(CapsuleCommitOp {
                        scope_key: record.scope_key.clone(),
                        expected_revision: record.revision,
                        expected_save_nonce: record.save_nonce.clone(),
                        recipient_session_id: session_id.clone(),
                    });
                    if shadow_state.shadow_needs_reinject {
                        shadow_commit = Some(ShadowCommitOp {
                            scope_key: scope_key.clone(),
                            expected_updated_at: shadow_state.shadow_updated_at,
                        });
                    }
                    meter_commit = Some(MeterCommitOp::ResetAfterInject {
                        transcript_path: t_path.clone(),
                        transcript_bytes: t_bytes,
                    });
                    let base_md = record.render_safe_markdown();
                    let drift = format_drift_banner_checked(&record.git_snapshot, &compare_snap, false);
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
                        session_id: Some(session_id.clone()),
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
                if shadow_state.shadow_updated_at > exp.saved_at {
                    shadow_fallback_allowed = true;
                }
            }
            AnchorLookupResult::UnavailableOrUnreadable { .. }
            | AnchorLookupResult::Ambiguous { .. }
            | AnchorLookupResult::Ineligible {
                expired_record: None, ..
            } => {}
        }

        let should_shadow_inject = !injected_capsule
            && shadow_fallback_allowed
            && (new_compact_event || shrunk_after_compact || shadow_state.shadow_needs_reinject)
            && has_shadow_state_for_scope(&shadow_state, Some(&snap), &session_scope);

        if should_shadow_inject {
            shadow_commit = Some(ShadowCommitOp {
                scope_key: scope_key.clone(),
                expected_updated_at: shadow_state.shadow_updated_at,
            });
            meter_commit = Some(MeterCommitOp::ResetAfterInject {
                transcript_path: t_path.clone(),
                transcript_bytes: t_bytes,
            });
            let sh_txt = render_shadow_capsule_checked(&shadow_state, &snap, false);
            emit_items.push(PendingHookItem {
                text: sh_txt,
                action: "hook_shadow_inject".to_string(),
                skill: "anchor".to_string(),
                repo: current_repo_str.clone(),
                platform: ident.platform.as_str().to_string(),
                session_id: Some(session_id.clone()),
                compact_epoch: Some(meter.compact_epoch),
                delivered_shards: Vec::new(),
                channel: "hook_shadow".to_string(),
                meta_extra: json!({}),
            });
        } else if !injected_capsule && norm_type == NormalizedEventType::PreInvocation {
            let mut meter_preview = meter.clone();
            if new_compact_event {
                meter_preview.reset_epoch_counters();
            }
            match evaluate_pre_invocation_nudge(&mut meter_preview, t_toks, t_path.is_some(), now) {
                NudgeDecision::HighWater {
                    text,
                    provider_usage_tokens,
                    tier,
                } => {
                    emit_items.retain(|it| {
                        !(it.action == "hook_anchor_nudge"
                            && it.meta_extra.get("kind").and_then(|v| v.as_str()) == Some("meter"))
                    });
                    emit_items.push(PendingHookItem {
                        text,
                        action: "hook_anchor_nudge".to_string(),
                        skill: "anchor".to_string(),
                        repo: current_repo_str.clone(),
                        platform: ident.platform.as_str().to_string(),
                        session_id: Some(session_id.clone()),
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
                        transcript_path: t_path.clone(),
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
                        session_id: Some(session_id.clone()),
                        compact_epoch: Some(meter.compact_epoch),
                        delivered_shards: Vec::new(),
                        channel: "hook_nudge".to_string(),
                        meta_extra: json!({"kind": "meter", "tier": tier}),
                    });
                    meter_commit = Some(MeterCommitOp::ApplyPreNudge {
                        transcript_path: t_path.clone(),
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

        // Channel 2a: OWNER_PREFERENCE recall ($0)
        let cur_ep = meter.compact_epoch;
        let should_pref_recall = event_name == "SessionStart"
            || (host == HookHost::Antigravity
                && event_name == "PreInvocation"
                && meter.agy_pref_emitted_epoch != Some(cur_ep));
        let mut agy_pref_epoch = None;
        if should_pref_recall {
            let res = prepare_hook_session_recall_with_resolver(
                storage,
                &root,
                Some(session_id.as_str()),
                Some(ident.platform.as_str()),
                false,
                resolver,
            );
            if !res.banner.is_empty() {
                emit_items.push(PendingHookItem {
                    text: res.banner,
                    action: "hook_session_recall".to_string(),
                    skill: "memory".to_string(),
                    repo: current_repo_str,
                    platform: ident.platform.as_str().to_string(),
                    session_id: Some(session_id.clone()),
                    compact_epoch: res.compact_epoch,
                    delivered_shards: res.delivered_shards,
                    channel: "hook_session".to_string(),
                    meta_extra: json!({}),
                });
                if host == HookHost::Antigravity && event_name == "PreInvocation" {
                    agy_pref_epoch = Some(cur_ep);
                }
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
                session_id,
                agy_pref_emitted_epoch: if emitted { agy_pref_epoch } else { None },
                popped_pending_row_ids: if emitted {
                    popped_pending_row_ids
                } else {
                    Vec::new()
                },
                capsule_commit: if emitted { capsule_commit } else { None },
                shadow_commit: if emitted { shadow_commit } else { None },
                meter_commit: if emitted { meter_commit } else { None },
                is_silent: !emitted,
                event_name,
            }),
        };
    }

    // 3. PostToolUse / AfterTool
    if norm_type == NormalizedEventType::ToolCompleted {
        let chars = extract_tool_output_chars(&payload);
        let est_toks = ((chars as f64) / 3.8).round().max(0.0) as i64;
        let acc = meter.accumulated_tool_tokens + est_toks;
        let mut last_tool_nudge = meter.last_tool_nudge_tokens;
        let mut nudge_cnt = meter.epoch_nudge_count;
        let mut nudge_ts = meter.last_nudge_ts;
        let calls = meter.tool_calls + 1;
        let mut tool_nudge_triggered = false;

        let mut pending_items = Vec::new();
        let (tool_name, _) = extract_tool_name_and_args(&payload);
        let low_tool = tool_name.to_ascii_lowercase();
        if matches!(
            low_tool.as_str(),
            "exec" | "bash" | "run_command" | "exec_command" | "shell"
        ) && est_toks >= SINGLE_TOOL_FLOOD_TOKENS
        {
            pending_items.push(PendingHookItem {
                text: format!(
                    "[Anchor Firewall] Last command emitted ~{}k est. tokens. Redirect verbose logs to `/tmp/*.log` and print only failing summaries.",
                    est_toks / 1000
                ),
                action: "hook_anchor_nudge".to_string(),
                skill: "anchor".to_string(),
                repo: root.to_string_lossy().into_owned(),
                platform: ident.platform.as_str().to_string(),
                session_id: Some(session_id.clone()),
                compact_epoch: Some(meter.compact_epoch),
                delivered_shards: Vec::new(),
                channel: "hook_nudge".to_string(),
                meta_extra: json!({"kind": "firewall"}),
            });
        }

        if let Some(needed) = next_nudge_delta(nudge_cnt) {
            if (acc - last_tool_nudge) >= needed && (now - nudge_ts) >= NUDGE_COOLDOWN_SECONDS {
                last_tool_nudge = acc;
                nudge_cnt += 1;
                nudge_ts = now;
                tool_nudge_triggered = true;
                let nudge_txt = jev_anchor::meter::format_anchor_meter_nudge(
                    &format!("~{}k est. raw tool tokens since last checkpoint.", acc / 1000),
                    nudge_cnt == 1,
                );
                pending_items.push(PendingHookItem {
                    text: nudge_txt,
                    action: "hook_anchor_nudge".to_string(),
                    skill: "anchor".to_string(),
                    repo: root.to_string_lossy().into_owned(),
                    platform: ident.platform.as_str().to_string(),
                    session_id: Some(session_id.clone()),
                    compact_epoch: Some(meter.compact_epoch),
                    delivered_shards: Vec::new(),
                    channel: "hook_nudge".to_string(),
                    meta_extra: json!({"kind": "meter"}),
                });
            }
        }

        shadow_state.bind_scope(&session_scope);
        let gates = update_shadow_and_check_milestone(&payload, &root, &snap, &mut shadow_state);
        let _ = save_shadow_state(&cache_db, &scope_key, &shadow_state);
        if !gates.is_empty() {
            pending_items.push(PendingHookItem {
                text: gates.join("\n"),
                action: "hook_memory_gate".to_string(),
                skill: "memory".to_string(),
                repo: root.to_string_lossy().into_owned(),
                platform: ident.platform.as_str().to_string(),
                session_id: Some(session_id.clone()),
                compact_epoch: Some(meter.compact_epoch),
                delivered_shards: Vec::new(),
                channel: "hook_gate".to_string(),
                meta_extra: json!({}),
            });
        }

        // Save passive observation counters during prepare; commit nudge markers after stdout for StandardHook.
        meter.accumulated_tool_tokens = acc;
        meter.tool_calls = calls;
        let mut tool_meter_commit = None;
        if host == HookHost::Antigravity {
            meter.last_tool_nudge_tokens = last_tool_nudge;
            meter.last_nudge_tokens = last_tool_nudge;
            meter.epoch_nudge_count = nudge_cnt;
            meter.last_nudge_ts = nudge_ts;
        } else if tool_nudge_triggered {
            tool_meter_commit = Some(MeterCommitOp::ApplyToolNudge {
                last_tool_nudge_tokens: last_tool_nudge,
                last_nudge_tokens: last_tool_nudge,
                epoch_nudge_count: nudge_cnt,
                last_nudge_ts: nudge_ts,
            });
        }
        let _ = save_meter(&cache_db, ident.platform, &session_id, &meter);

        // Channel 2b: File-anchored Memory recall ($0)
        let accessed_files = extract_accessed_file_paths(&payload, &root);
        if !accessed_files.is_empty() {
            let res = prepare_hook_file_recall_with_resolver(
                storage,
                &root,
                &accessed_files,
                Some(session_id.as_str()),
                Some(ident.platform.as_str()),
                false,
                resolver,
            );
            if !res.banner.is_empty() {
                pending_items.push(PendingHookItem {
                    text: res.banner,
                    action: "hook_file_recall".to_string(),
                    skill: "memory".to_string(),
                    repo: root.to_string_lossy().into_owned(),
                    platform: ident.platform.as_str().to_string(),
                    session_id: Some(session_id.clone()),
                    compact_epoch: res.compact_epoch,
                    delivered_shards: res.delivered_shards,
                    channel: "hook_file".to_string(),
                    meta_extra: json!({}),
                });
            }
        }

        if !pending_items.is_empty() {
            if host == HookHost::Antigravity {
                queue_agy_pending(
                    &cache_db,
                    ident.platform,
                    &session_id,
                    &boundary_digest,
                    &pending_items,
                );
                return HookPreparedOutput {
                    stdout_json: "{}".to_string(),
                    commit_plan: None,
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
                    session_id,
                    agy_pref_emitted_epoch: None,
                    popped_pending_row_ids: Vec::new(),
                    capsule_commit: None,
                    shadow_commit: None,
                    meter_commit: if emitted { tool_meter_commit } else { None },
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
                session_id,
                agy_pref_emitted_epoch: None,
                popped_pending_row_ids: Vec::new(),
                capsule_commit: None,
                shadow_commit: None,
                meter_commit: None,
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
            session_id,
            agy_pref_emitted_epoch: None,
            popped_pending_row_ids: Vec::new(),
            capsule_commit: None,
            shadow_commit: None,
            meter_commit: None,
            is_silent: true,
            event_name,
        }),
    }
}

/// Commit delivered shards, pending queue deletions, capsule/shadow reinject clears,
/// meter nudge markers, and telemetry ONLY after stdout emission & flush succeeded (`CE07-A` + `D5`).
pub fn commit_emitted(storage: &StorageManager, plan: &HookCommitPlan) {
    let Ok(mut cache_db) = storage.open_cache_db(LockWaitBudget::DEFAULT_SILENT_HOOK) else {
        return;
    };

    if plan.is_silent || plan.items.is_empty() {
        let _ = cache_db.record_silent_hook_call(
            plan.platform.as_str(),
            Some(&plan.default_repo.to_string_lossy()),
            None,
        );
        return;
    }

    // 1. Delete ONLY the exact popped pending queue rows + expired rows for this host session
    let hkey = HostSessionKey::new(plan.platform, &plan.session_id).storage_key();
    let now = now_unix_secs();
    let _ = cache_db.conn().execute(
        "DELETE FROM hook_pending_queue WHERE host_session_key = ?1 AND expires_at <= ?2",
        params![&hkey, now],
    );
    for row_id in &plan.popped_pending_row_ids {
        let _ = cache_db.conn().execute(
            "DELETE FROM hook_pending_queue WHERE id = ?1 AND host_session_key = ?2",
            params![row_id, &hkey],
        );
    }

    // 2. Conditionally commit capsule injection on (scope_key, revision, save_nonce)
    if let Some(ref cc) = plan.capsule_commit {
        if let Ok(mut sdb) = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL) {
            let _ = commit_capsule_emitted_cas(
                &mut sdb,
                &cc.scope_key,
                cc.expected_revision,
                &cc.expected_save_nonce,
                &cc.recipient_session_id,
            );
        }
    }

    // 3. Conditionally clear shadow_needs_reinject if shadow wasn't overwritten after prepare
    if let Some(ref sc) = plan.shadow_commit {
        let mut sh = load_shadow_state(&cache_db, &sc.scope_key);
        if sh.shadow_needs_reinject && sh.shadow_updated_at <= sc.expected_updated_at + 1e-6 {
            sh.shadow_needs_reinject = false;
            let _ = save_shadow_state(&cache_db, &sc.scope_key, &sh);
        }
    }

    // 4. Apply deferred meter updates & agy_pref_emitted_epoch
    if plan.meter_commit.is_some() || plan.agy_pref_emitted_epoch.is_some() {
        let mut meter = load_meter(&cache_db, plan.platform, &plan.session_id);
        if let Some(ep) = plan.agy_pref_emitted_epoch {
            meter.agy_pref_emitted_epoch = Some(ep);
        }
        if let Some(ref mc) = plan.meter_commit {
            match mc {
                MeterCommitOp::ResetAfterInject {
                    transcript_path,
                    transcript_bytes,
                } => {
                    meter.baseline_transcript_bytes = *transcript_bytes;
                    meter.last_seen_transcript_bytes = *transcript_bytes;
                    meter.transcript_path = transcript_path.clone();
                    meter.reset_epoch_counters();
                }
                MeterCommitOp::ApplyPreNudge {
                    transcript_path,
                    last_transcript_nudge_tokens,
                    last_nudge_tokens,
                    epoch_nudge_count,
                    last_nudge_ts,
                    high_water_warned_at_tokens,
                    accumulated_tool_tokens,
                } => {
                    if let Some(ref tp) = transcript_path {
                        meter.transcript_path = Some(tp.clone());
                    }
                    meter.last_transcript_nudge_tokens = *last_transcript_nudge_tokens;
                    meter.last_nudge_tokens = *last_nudge_tokens;
                    meter.epoch_nudge_count = *epoch_nudge_count;
                    meter.last_nudge_ts = *last_nudge_ts;
                    meter.high_water_warned_at_tokens = *high_water_warned_at_tokens;
                    meter.accumulated_tool_tokens = *accumulated_tool_tokens;
                }
                MeterCommitOp::ApplyToolNudge {
                    last_tool_nudge_tokens,
                    last_nudge_tokens,
                    epoch_nudge_count,
                    last_nudge_ts,
                } => {
                    meter.last_tool_nudge_tokens = *last_tool_nudge_tokens;
                    meter.last_nudge_tokens = *last_nudge_tokens;
                    meter.epoch_nudge_count = *epoch_nudge_count;
                    meter.last_nudge_ts = *last_nudge_ts;
                }
            }
        }
        let _ = save_meter(&cache_db, plan.platform, &plan.session_id, &meter);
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
        if !item.delivered_shards.is_empty() {
            mark_shards_delivered(
                storage,
                &repo_path,
                &item.delivered_shards,
                item.session_id.as_deref(),
                Some(&item.platform),
                &item.channel,
                item.compact_epoch,
            );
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
