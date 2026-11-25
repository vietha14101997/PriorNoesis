use crate::adapters::{detect_hook_host, format_hook_response, normalize_lifecycle_event, HookHost};
use crate::NormalizedEventType;
use jev_anchor::capsule::format_drift_banner;
use jev_anchor::meter::{evaluate_pre_invocation_nudge, next_nudge_delta, NudgeDecision};
use jev_anchor::shadow::{
    extract_accessed_file_paths, extract_tool_name_and_args, extract_tool_output_chars,
    has_shadow_state, render_shadow_capsule, update_shadow_and_check_milestone,
};
use jev_anchor::store::{
    load_meter, load_shadow_state, make_scope, resolve_effective_capsule, save_meter,
    save_shadow_state, upsert_capsule_record,
};
use jev_anchor::transcript::{
    detect_live_transcript_bytes, scan_antigravity_transcript, transcript_delta_tokens,
};
use jev_anchor::{
    AUTO_EXPIRE_SECONDS, NUDGE_COOLDOWN_SECONDS, SINGLE_TOOL_FLOOD_TOKENS,
};
use jev_core::git::{find_nearest_git_root, git_snapshot};
use jev_core::session::resolve_session_identity;
use jev_core::{estimate_tokens, now_unix_secs, HostSessionKey, Platform};
use jev_memory::recall::{
    mark_shards_delivered, prepare_hook_file_recall_with_resolver,
    prepare_hook_session_recall_with_resolver, DeliveredShardRef,
};
use jev_memory::{AnchorResolver, LegacyV1Resolver};
use jev_storage::{CacheDb, LockWaitBudget, StorageManager};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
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
pub struct HookCommitPlan {
    pub items: Vec<PendingHookItem>,
    pub platform: Platform,
    pub default_repo: PathBuf,
    pub session_id: String,
    pub agy_pref_emitted_epoch: Option<i64>,
    pub is_silent: bool,
    pub event_name: String,
}

#[derive(Debug, Clone)]
pub struct HookPreparedOutput {
    pub stdout_json: String,
    pub commit_plan: Option<HookCommitPlan>,
}

fn is_duplicate_hook_call(cache_db: &CacheDb, session_id: &str, event_name: &str, raw_stdin: &str) -> bool {
    let now = now_unix_secs();
    let mut hasher = Sha1::new();
    hasher.update(format!("{session_id}|{event_name}|").as_bytes());
    hasher.update(raw_stdin.as_bytes());
    let sig = hex::encode(&hasher.finalize()[..10]);

    let _ = cache_db
        .conn()
        .execute("DELETE FROM hook_dedup WHERE (?1 - created_at) >= 2.5", params![now]);

    let exists: Option<f64> = cache_db
        .conn()
        .query_row(
            "SELECT created_at FROM hook_dedup WHERE sig_hash = ?1",
            params![&sig],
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

fn queue_agy_pending(cache_db: &CacheDb, platform: Platform, session_id: &str, items: &[PendingHookItem]) {
    if items.is_empty() {
        return;
    }
    let hkey = HostSessionKey::new(platform, session_id).storage_key();
    let now = now_unix_secs();
    let expires = now + 900.0;
    for it in items {
        let thash = hex::encode(&Sha1::digest(it.text.trim().as_bytes())[..10]);
        if let Ok(json_s) = serde_json::to_string(it) {
            let _ = cache_db.conn().execute(
                "INSERT OR IGNORE INTO hook_pending_queue (host_session_key, text_hash, item_json, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![&hkey, thash, json_s, now, expires],
            );
        }
    }
    // Keep at most 6 newest pending items per session
    let _ = cache_db.conn().execute(
        "DELETE FROM hook_pending_queue
         WHERE host_session_key = ?1
           AND id NOT IN (
               SELECT id FROM hook_pending_queue WHERE host_session_key = ?1 ORDER BY id DESC LIMIT 6
           )",
        params![&hkey],
    );
}

fn pop_agy_pending(cache_db: &CacheDb, platform: Platform, session_id: &str) -> Vec<PendingHookItem> {
    let hkey = HostSessionKey::new(platform, session_id).storage_key();
    let now = now_unix_secs();
    let mut out = Vec::new();
    if let Ok(mut stmt) = cache_db.conn().prepare(
        "SELECT item_json, expires_at FROM hook_pending_queue WHERE host_session_key = ?1 ORDER BY id ASC",
    ) {
        if let Ok(rows) = stmt.query_map(params![&hkey], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?))
        }) {
            for r in rows.flatten() {
                if r.1 > now {
                    if let Ok(item) = serde_json::from_str::<PendingHookItem>(&r.0) {
                        if !item.text.trim().is_empty() {
                            out.push(item);
                        }
                    }
                }
            }
        }
    }
    let _ = cache_db
        .conn()
        .execute("DELETE FROM hook_pending_queue WHERE host_session_key = ?1", params![&hkey]);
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
    let ident = resolve_session_identity(None, None, None, None, Some(&payload), Some(&root));
    let session_id = ident.session_id.clone().unwrap_or_else(|| "default".to_string());

    // Fail-open on cache.sqlite lock contention (>25ms budget)
    let Ok(cache_db) = storage.open_cache_db(LockWaitBudget::DEFAULT_SILENT_HOOK) else {
        return HookPreparedOutput {
            stdout_json: "{}".to_string(),
            commit_plan: None,
        };
    };

    if is_duplicate_hook_call(&cache_db, &session_id, &event_name, raw_stdin) {
        return HookPreparedOutput {
            stdout_json: "{}".to_string(),
            commit_plan: None,
        };
    }

    // Hot-path: avoid running `git status --porcelain` on every hook! Use gix-discover/gix-ref only.
    let snap = git_snapshot(&root, false);
    let norm_type = normalize_lifecycle_event(&event_name, &payload);
    let scope_key = make_scope(
        ident.platform,
        &snap,
        ident.task_id.as_deref(),
        (session_id != "default").then_some(session_id.as_str()),
        ident.role.as_deref(),
    )
    .scope_hash();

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

    let state_db = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).ok();
    let (mut rec_opt, compare_snap, resolve_meta) = if let Some(ref sdb) = state_db {
        resolve_effective_capsule(
            sdb,
            &root,
            &snap,
            ident.platform,
            ident.task_id.as_deref(),
            (session_id != "default").then_some(session_id.as_str()),
            ident.role.as_deref(),
            true,
            (!active_subrepos.is_empty()).then_some(&active_subrepos),
        )
    } else {
        (None, snap.clone(), Default::default())
    };

    let mut meter = load_meter(&cache_db, ident.platform, &session_id);
    let t_path_hint = payload
        .get("transcriptPath")
        .or_else(|| payload.get("transcript_path"))
        .and_then(|v| v.as_str());
    let (t_path, t_bytes) = detect_live_transcript_bytes(
        t_path_hint,
        (session_id != "default").then_some(session_id.as_str()),
        session_id == "default",
    );

    if session_id != "default"
        && (matches!(
            norm_type,
            NormalizedEventType::CompactBefore | NormalizedEventType::CompactAfter
        ) || t_path.is_some()
            || meter.transcript_path.is_some()
            || host == HookHost::StandardHook)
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
        if let Some(ref mut rec) = rec_opt {
            rec.needs_reinject = true;
            if let Some(ref sdb) = state_db {
                let _ = upsert_capsule_record(sdb, rec);
            }
        } else if !resolve_meta.ambiguous && has_shadow_state(&shadow_state, Some(&snap)) {
            shadow_state.shadow_needs_reinject = true;
            let _ = save_shadow_state(&cache_db, &scope_key, &shadow_state);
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
        if host == HookHost::Antigravity
            && matches!(event_name.as_str(), "PreInvocation" | "SessionStart")
        {
            emit_items.extend(pop_agy_pending(&cache_db, ident.platform, &session_id));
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
            let _ = save_meter(&cache_db, ident.platform, &session_id, &meter);
        }

        let is_fresh = rec_opt
            .as_ref()
            .map(|r| !r.rendered_markdown.is_empty() && (now - r.saved_at) <= (AUTO_EXPIRE_SECONDS as f64))
            .unwrap_or(false);

        let should_inject = if let Some(ref rec) = rec_opt {
            is_fresh
                && (rec.needs_reinject
                    || new_compact_event
                    || shrunk_after_compact
                    || norm_type == NormalizedEventType::SessionResume
                    || (event_name == "SessionStart" && !rec.injected_sessions.contains(&session_id)))
        } else {
            false
        };

        let should_shadow_inject = !should_inject
            && !is_fresh
            && !resolve_meta.ambiguous
            && (new_compact_event || shrunk_after_compact || shadow_state.shadow_needs_reinject)
            && has_shadow_state(&shadow_state, Some(&snap));

        if should_inject {
            if let Some(ref mut rec) = rec_opt {
                rec.needs_reinject = false;
                if !rec.injected_sessions.contains(&session_id) {
                    rec.injected_sessions.push(session_id.clone());
                    if rec.injected_sessions.len() > 8 {
                        let d = rec.injected_sessions.len() - 8;
                        rec.injected_sessions.drain(..d);
                    }
                }
                if let Some(ref sdb) = state_db {
                    let _ = upsert_capsule_record(sdb, rec);
                }
                meter.baseline_transcript_bytes = t_bytes;
                meter.last_seen_transcript_bytes = t_bytes;
                meter.transcript_path = t_path.clone();
                meter.reset_epoch_counters();
                let _ = save_meter(&cache_db, ident.platform, &session_id, &meter);
                if shadow_state.shadow_needs_reinject {
                    shadow_state.shadow_needs_reinject = false;
                    let _ = save_shadow_state(&cache_db, &scope_key, &shadow_state);
                }
                let drift = format_drift_banner(&rec.git_snapshot, &compare_snap);
                let cap_txt = if drift.is_empty() {
                    rec.rendered_markdown.clone()
                } else {
                    format!("{}\n{drift}", rec.rendered_markdown)
                };
                emit_items.push(PendingHookItem {
                    text: cap_txt,
                    action: "hook_capsule_inject".to_string(),
                    skill: "anchor".to_string(),
                    repo: root.to_string_lossy().into_owned(),
                    platform: ident.platform.as_str().to_string(),
                    session_id: (session_id != "default").then_some(session_id.clone()),
                    compact_epoch: Some(meter.compact_epoch),
                    delivered_shards: Vec::new(),
                    channel: "hook_capsule".to_string(),
                    meta_extra: json!({}),
                });
            }
        } else if should_shadow_inject {
            shadow_state.shadow_needs_reinject = false;
            let _ = save_shadow_state(&cache_db, &scope_key, &shadow_state);
            meter.baseline_transcript_bytes = t_bytes;
            meter.last_seen_transcript_bytes = t_bytes;
            meter.transcript_path = t_path.clone();
            meter.reset_epoch_counters();
            let _ = save_meter(&cache_db, ident.platform, &session_id, &meter);
            let sh_txt = render_shadow_capsule(&shadow_state, &snap);
            emit_items.push(PendingHookItem {
                text: sh_txt,
                action: "hook_shadow_inject".to_string(),
                skill: "anchor".to_string(),
                repo: root.to_string_lossy().into_owned(),
                platform: ident.platform.as_str().to_string(),
                session_id: (session_id != "default").then_some(session_id.clone()),
                compact_epoch: Some(meter.compact_epoch),
                delivered_shards: Vec::new(),
                channel: "hook_shadow".to_string(),
                meta_extra: json!({}),
            });
        } else if norm_type == NormalizedEventType::PreInvocation {
            if new_compact_event {
                meter.reset_epoch_counters();
            }
            match evaluate_pre_invocation_nudge(&mut meter, t_toks, t_path.is_some(), now) {
                NudgeDecision::HighWater {
                    text,
                    provider_usage_tokens,
                    tier,
                } => {
                    // High-water dedup: drop pending meter nudges in same PreInvocation!
                    emit_items.retain(|it| {
                        !(it.action == "hook_anchor_nudge"
                            && it.meta_extra.get("kind").and_then(|v| v.as_str()) == Some("meter"))
                    });
                    emit_items.push(PendingHookItem {
                        text,
                        action: "hook_anchor_nudge".to_string(),
                        skill: "anchor".to_string(),
                        repo: root.to_string_lossy().into_owned(),
                        platform: ident.platform.as_str().to_string(),
                        session_id: (session_id != "default").then_some(session_id.clone()),
                        compact_epoch: Some(meter.compact_epoch),
                        delivered_shards: Vec::new(),
                        channel: "hook_nudge".to_string(),
                        meta_extra: json!({
                            "kind": "high_water",
                            "provider_usage_tokens": provider_usage_tokens,
                            "tier": tier,
                        }),
                    });
                }
                NudgeDecision::Meter { text, tier } => {
                    emit_items.push(PendingHookItem {
                        text,
                        action: "hook_anchor_nudge".to_string(),
                        skill: "anchor".to_string(),
                        repo: root.to_string_lossy().into_owned(),
                        platform: ident.platform.as_str().to_string(),
                        session_id: (session_id != "default").then_some(session_id.clone()),
                        compact_epoch: Some(meter.compact_epoch),
                        delivered_shards: Vec::new(),
                        channel: "hook_nudge".to_string(),
                        meta_extra: json!({"kind": "meter", "tier": tier}),
                    });
                }
                NudgeDecision::None => {}
            }
            let _ = save_meter(&cache_db, ident.platform, &session_id, &meter);
        }

        // Channel 2a: OWNER_PREFERENCE recall ($0)
        let cur_ep = meter.compact_epoch;
        let should_pref_recall = event_name == "SessionStart"
            || (host == HookHost::Antigravity
                && event_name == "PreInvocation"
                && meter.agy_pref_emitted_epoch != Some(cur_ep));
        let mut agy_pref_epoch = None;
        if should_pref_recall {
            let sid_opt = (session_id != "default").then_some(session_id.as_str());
            let res = prepare_hook_session_recall_with_resolver(
                storage,
                &root,
                sid_opt,
                Some(ident.platform.as_str()),
                false,
                resolver,
            );
            if !res.banner.is_empty() {
                emit_items.push(PendingHookItem {
                    text: res.banner,
                    action: "hook_session_recall".to_string(),
                    skill: "memory".to_string(),
                    repo: root.to_string_lossy().into_owned(),
                    platform: ident.platform.as_str().to_string(),
                    session_id: sid_opt.map(|s| s.to_string()),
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
        let calls = meter.tool_calls + 1;

        let mut pending_items = Vec::new();
        let (tool_name, _) = extract_tool_name_and_args(&payload);
        if matches!(
            tool_name.as_str(),
            "exec" | "Bash" | "run_command" | "exec_command" | "shell"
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
                session_id: (session_id != "default").then_some(session_id.clone()),
                compact_epoch: Some(meter.compact_epoch),
                delivered_shards: Vec::new(),
                channel: "hook_nudge".to_string(),
                meta_extra: json!({"kind": "firewall"}),
            });
        }

        if let Some(needed) = next_nudge_delta(nudge_cnt) {
            if (acc - last_tool_nudge) >= needed
                && (now - meter.last_nudge_ts) >= NUDGE_COOLDOWN_SECONDS
            {
                last_tool_nudge = acc;
                nudge_cnt += 1;
                meter.last_nudge_ts = now;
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
                    session_id: (session_id != "default").then_some(session_id.clone()),
                    compact_epoch: Some(meter.compact_epoch),
                    delivered_shards: Vec::new(),
                    channel: "hook_nudge".to_string(),
                    meta_extra: json!({"kind": "meter"}),
                });
            }
        }

        let gates = update_shadow_and_check_milestone(&payload, &root, &snap, &mut shadow_state);
        let _ = save_shadow_state(&cache_db, &scope_key, &shadow_state);
        if !gates.is_empty() {
            pending_items.push(PendingHookItem {
                text: gates.join("\n"),
                action: "hook_memory_gate".to_string(),
                skill: "memory".to_string(),
                repo: root.to_string_lossy().into_owned(),
                platform: ident.platform.as_str().to_string(),
                session_id: (session_id != "default").then_some(session_id.clone()),
                compact_epoch: Some(meter.compact_epoch),
                delivered_shards: Vec::new(),
                channel: "hook_gate".to_string(),
                meta_extra: json!({}),
            });
        }

        meter.accumulated_tool_tokens = acc;
        meter.last_tool_nudge_tokens = last_tool_nudge;
        meter.last_nudge_tokens = last_tool_nudge;
        meter.epoch_nudge_count = nudge_cnt;
        meter.tool_calls = calls;
        let _ = save_meter(&cache_db, ident.platform, &session_id, &meter);

        // Channel 2b: File-anchored Memory recall ($0)
        let accessed_files = extract_accessed_file_paths(&payload, &root);
        if !accessed_files.is_empty() {
            let sid_opt = (session_id != "default").then_some(session_id.as_str());
            let res = prepare_hook_file_recall_with_resolver(
                storage,
                &root,
                &accessed_files,
                sid_opt,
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
                    session_id: sid_opt.map(|s| s.to_string()),
                    compact_epoch: res.compact_epoch,
                    delivered_shards: res.delivered_shards,
                    channel: "hook_file".to_string(),
                    meta_extra: json!({}),
                });
            }
        }

        if !pending_items.is_empty() {
            if host == HookHost::Antigravity {
                queue_agy_pending(&cache_db, ident.platform, &session_id, &pending_items);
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
            is_silent: true,
            event_name,
        }),
    }
}

/// Commit delivered shards & telemetry ONLY after stdout emission succeeded (CE07-A).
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

    if let Some(ep) = plan.agy_pref_emitted_epoch {
        let mut meter = load_meter(&cache_db, plan.platform, &plan.session_id);
        meter.agy_pref_emitted_epoch = Some(ep);
        let _ = save_meter(&cache_db, plan.platform, &plan.session_id, &meter);
    }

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
