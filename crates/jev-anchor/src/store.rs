use crate::capsule::{audit_capsule, validate_and_render_capsule, verify_pins_with_resolver, AnchorCapsule, AuditResult};
use crate::meter::AdaptiveMeterState;
use crate::shadow::ShadowState;
use crate::transcript::{detect_live_transcript_bytes, scan_antigravity_transcript};
use crate::{AnchorError, AUTO_EXPIRE_SECONDS};
use jev_core::git::{git_snapshot, GitSnapshot};
use jev_core::{now_unix_secs, HostSessionKey, Platform, WorktreeSessionScope};
use jev_judgment::DecisionBackend;
use jev_storage::{CacheDb, LockWaitBudget, StateDb, StorageManager};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredCapsuleRecord {
    pub scope_key: String,
    pub platform: Platform,
    pub repo_root: String,
    pub worktree_id: String,
    pub branch: Option<String>,
    pub task_id: Option<String>,
    pub session_id: Option<String>,
    pub role: Option<String>,
    pub handoff: bool,
    pub needs_reinject: bool,
    pub revision: i64,
    pub source_kind: String,
    pub capsule: AnchorCapsule,
    pub rendered_markdown: String,
    pub git_snapshot: GitSnapshot,
    pub jev_audit: AuditResult,
    pub injected_sessions: Vec<String>,
    pub saved_at: f64,
}

#[derive(Debug, Clone, Default)]
pub struct ResolveMeta {
    pub ambiguous: bool,
    pub ambiguous_repos: Vec<String>,
}

pub fn make_scope(
    platform: Platform,
    snap: &GitSnapshot,
    task_id: Option<&str>,
    session_id: Option<&str>,
    role: Option<&str>,
) -> WorktreeSessionScope {
    WorktreeSessionScope {
        platform,
        repo_root: snap.repo_root.clone(),
        worktree_id: snap.state_key.clone(),
        branch: Some(snap.branch.clone()),
        session_id: session_id.filter(|s| !s.is_empty() && *s != "default").map(|s| s.to_string()),
        task_id: task_id.filter(|s| !s.is_empty()).map(|s| s.to_string()),
        role: role.filter(|s| !s.is_empty()).map(|s| s.to_string()),
    }
}

pub fn load_capsule_by_scope(state_db: &StateDb, scope_key: &str) -> Option<StoredCapsuleRecord> {
    let row = state_db
        .conn()
        .query_row(
            "SELECT scope_key, platform, repo_root, worktree_id, branch, task_id, session_id, role,
                    handoff, needs_reinject, revision, source_kind, capsule_json, rendered_markdown,
                    git_snapshot_json, jev_audit_json, injected_sessions, saved_at
             FROM anchor_capsules WHERE scope_key = ?1",
            params![scope_key],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, i64>(8)? != 0,
                    r.get::<_, i64>(9)? != 0,
                    r.get::<_, i64>(10)?,
                    r.get::<_, String>(11)?,
                    r.get::<_, String>(12)?,
                    r.get::<_, String>(13)?,
                    r.get::<_, String>(14)?,
                    r.get::<_, String>(15)?,
                    r.get::<_, String>(16)?,
                    r.get::<_, f64>(17)?,
                ))
            },
        )
        .ok()?;
    let capsule: AnchorCapsule = serde_json::from_str(&row.12).ok()?;
    let git_snapshot: GitSnapshot = serde_json::from_str(&row.14).ok()?;
    let jev_audit: AuditResult = serde_json::from_str(&row.15).unwrap_or(AuditResult {
        status: "unknown".to_string(),
        ok: true,
        verified: false,
        failures: Vec::new(),
        scores: Default::default(),
        cost_usd: 0.0,
    });
    let injected_sessions: Vec<String> = serde_json::from_str(&row.16).unwrap_or_default();
    Some(StoredCapsuleRecord {
        scope_key: row.0,
        platform: Platform::parse_lossy(&row.1),
        repo_root: row.2,
        worktree_id: row.3,
        branch: row.4,
        task_id: row.5,
        session_id: row.6,
        role: row.7,
        handoff: row.8,
        needs_reinject: row.9,
        revision: row.10,
        source_kind: row.11,
        capsule,
        rendered_markdown: row.13,
        git_snapshot,
        jev_audit,
        injected_sessions,
        saved_at: row.17,
    })
}

pub fn upsert_capsule_record(state_db: &StateDb, rec: &StoredCapsuleRecord) -> Result<(), AnchorError> {
    state_db.conn().execute(
        "INSERT INTO anchor_capsules
         (scope_key, platform, repo_root, worktree_id, branch, task_id, session_id, role,
          handoff, needs_reinject, revision, source_kind, capsule_json, rendered_markdown,
          git_snapshot_json, jev_audit_json, injected_sessions, saved_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
         ON CONFLICT(scope_key) DO UPDATE SET
           handoff = excluded.handoff,
           needs_reinject = excluded.needs_reinject,
           revision = excluded.revision,
           source_kind = excluded.source_kind,
           capsule_json = excluded.capsule_json,
           rendered_markdown = excluded.rendered_markdown,
           git_snapshot_json = excluded.git_snapshot_json,
           jev_audit_json = excluded.jev_audit_json,
           injected_sessions = excluded.injected_sessions,
           saved_at = excluded.saved_at",
        params![
            &rec.scope_key,
            rec.platform.as_str(),
            &rec.repo_root,
            &rec.worktree_id,
            &rec.branch,
            &rec.task_id,
            &rec.session_id,
            &rec.role,
            if rec.handoff { 1 } else { 0 },
            if rec.needs_reinject { 1 } else { 0 },
            rec.revision,
            &rec.source_kind,
            serde_json::to_string(&rec.capsule)?,
            &rec.rendered_markdown,
            serde_json::to_string(&rec.git_snapshot)?,
            serde_json::to_string(&rec.jev_audit)?,
            serde_json::to_string(&rec.injected_sessions)?,
            rec.saved_at,
        ],
    )?;
    Ok(())
}

pub fn load_meter(cache_db: &CacheDb, platform: Platform, session_id: &str) -> AdaptiveMeterState {
    let hkey = HostSessionKey::new(platform, session_id).storage_key();
    let row: Option<(i64, i64, f64, String)> = cache_db
        .conn()
        .query_row(
            "SELECT compact_epoch, lifecycle_tracked, last_compact_ts, meter_json
             FROM anchor_meters WHERE host_session_key = ?1",
            params![&hkey],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .ok();
    match row {
        Some((ep, lt, lct, mj)) => {
            let mut m: AdaptiveMeterState = serde_json::from_str(&mj).unwrap_or_default();
            m.compact_epoch = ep;
            m.lifecycle_tracked = lt != 0;
            m.last_compact_epoch_ts = lct;
            m
        }
        None => AdaptiveMeterState::default(),
    }
}

pub fn save_meter(
    cache_db: &CacheDb,
    platform: Platform,
    session_id: &str,
    meter: &AdaptiveMeterState,
) -> Result<(), AnchorError> {
    let hkey = HostSessionKey::new(platform, session_id).storage_key();
    let mj = serde_json::to_string(meter)?;
    cache_db.conn().execute(
        "INSERT INTO anchor_meters
         (host_session_key, platform, session_id, compact_epoch, lifecycle_tracked, last_compact_ts, meter_json, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(host_session_key) DO UPDATE SET
           compact_epoch = excluded.compact_epoch,
           lifecycle_tracked = excluded.lifecycle_tracked,
           last_compact_ts = excluded.last_compact_ts,
           meter_json = excluded.meter_json,
           updated_at = excluded.updated_at",
        params![
            &hkey,
            platform.as_str(),
            session_id,
            meter.compact_epoch,
            if meter.lifecycle_tracked { 1 } else { 0 },
            meter.last_compact_epoch_ts,
            mj,
            now_unix_secs(),
        ],
    )?;
    Ok(())
}

pub fn load_shadow_state(cache_db: &CacheDb, scope_key: &str) -> ShadowState {
    let row: Option<(String, i64)> = cache_db
        .conn()
        .query_row(
            "SELECT shadow_json, needs_reinject FROM anchor_shadow_state WHERE scope_key = ?1",
            params![scope_key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok();
    match row {
        Some((sj, nr)) => {
            let mut st: ShadowState = serde_json::from_str(&sj).unwrap_or_default();
            st.shadow_needs_reinject = nr != 0;
            st
        }
        None => ShadowState::default(),
    }
}

pub fn save_shadow_state(
    cache_db: &CacheDb,
    scope_key: &str,
    shadow: &ShadowState,
) -> Result<(), AnchorError> {
    let sj = serde_json::to_string(shadow)?;
    cache_db.conn().execute(
        "INSERT INTO anchor_shadow_state
         (scope_key, git_state_key, shadow_json, needs_reinject, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(scope_key) DO UPDATE SET
           git_state_key = excluded.git_state_key,
           shadow_json = excluded.shadow_json,
           needs_reinject = excluded.needs_reinject,
           updated_at = excluded.updated_at",
        params![
            scope_key,
            &shadow.git_state_key,
            sj,
            if shadow.shadow_needs_reinject { 1 } else { 0 },
            now_unix_secs(),
        ],
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn persist_validated_capsule(
    storage: &StorageManager,
    root: &Path,
    snap: &GitSnapshot,
    payload: &Value,
    platform: Platform,
    task_id: Option<&str>,
    session_id: Option<&str>,
    role: Option<&str>,
    handoff_flag: bool,
    verify_pins_flag: bool,
    force: bool,
    source_kind: &str,
    backend: Option<&dyn DecisionBackend>,
) -> Result<StoredCapsuleRecord, AnchorError> {
    let resolver = jev_symbol::LegacyV1Resolver::new();
    persist_validated_capsule_with_resolver(
        storage,
        root,
        snap,
        payload,
        platform,
        task_id,
        session_id,
        role,
        handoff_flag,
        verify_pins_flag,
        force,
        source_kind,
        backend,
        &resolver,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn persist_validated_capsule_with_resolver(
    storage: &StorageManager,
    root: &Path,
    snap: &GitSnapshot,
    payload: &Value,
    platform: Platform,
    task_id: Option<&str>,
    session_id: Option<&str>,
    role: Option<&str>,
    handoff_flag: bool,
    verify_pins_flag: bool,
    force: bool,
    source_kind: &str,
    backend: Option<&dyn DecisionBackend>,
    resolver: &dyn jev_symbol::AnchorResolver,
) -> Result<StoredCapsuleRecord, AnchorError> {
    let (capsule, rendered) = validate_and_render_capsule(payload, snap)?;
    if verify_pins_flag {
        verify_pins_with_resolver(root, &capsule.pinned_locations, resolver)?;
    }

    let audit = audit_capsule(&capsule, Some(root), backend);
    if !audit.ok && !force {
        return Err(AnchorError::QualityRejected(format!(
            "JEV quality gate rejected vague/bloated anchor: {}",
            audit.failures.join("; ")
        )));
    }

    let scope = make_scope(platform, snap, task_id, session_id, role);
    let scope_key = scope.scope_hash();
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)?;
    let prev = load_capsule_by_scope(&sdb, &scope_key);
    let new_rev = prev.as_ref().map(|p| p.revision + 1).unwrap_or(1);
    let handoff_ready = handoff_flag
        || (task_id.is_none()
            && session_id.filter(|s| *s != "default").is_none()
            && role.is_none());

    let rec = StoredCapsuleRecord {
        scope_key: scope_key.clone(),
        platform,
        repo_root: snap.repo_root.clone(),
        worktree_id: snap.state_key.clone(),
        branch: Some(snap.branch.clone()),
        task_id: task_id.map(|s| s.to_string()),
        session_id: session_id.map(|s| s.to_string()),
        role: role.map(|s| s.to_string()),
        handoff: handoff_ready,
        needs_reinject: false,
        revision: new_rev,
        source_kind: source_kind.to_string(),
        capsule,
        rendered_markdown: rendered,
        git_snapshot: snap.clone(),
        jev_audit: audit,
        injected_sessions: Vec::new(),
        saved_at: now_unix_secs(),
    };
    upsert_capsule_record(&sdb, &rec)?;

    // Reset meter epoch counters & clear shadow reinject in cache.sqlite
    if let Ok(cdb) = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL) {
        let sid = session_id.unwrap_or("default");
        let mut meter = load_meter(&cdb, platform, sid);
        meter.reset_epoch_counters();
        let (t_path, t_bytes) = detect_live_transcript_bytes(None, session_id, true);
        meter.transcript_path = t_path.clone();
        meter.baseline_transcript_bytes = t_bytes;
        meter.last_seen_transcript_bytes = t_bytes;
        meter.epoch_start_offset = t_bytes;
        meter.last_seen_head_sha = snap.head_sha.clone();
        if let Some(ref tp) = t_path {
            if tp.ends_with(".jsonl") {
                scan_antigravity_transcript(Path::new(tp), &mut meter);
                meter.epoch_start_offset = meter.read_offset;
            }
        }
        let _ = save_meter(&cdb, platform, sid, &meter);

        let mut shadow = load_shadow_state(&cdb, &scope_key);
        if shadow.shadow_needs_reinject {
            shadow.shadow_needs_reinject = false;
            let _ = save_shadow_state(&cdb, &scope_key, &shadow);
        }
    }

    Ok(rec)
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_effective_capsule(
    state_db: &StateDb,
    root: &Path,
    snap: &GitSnapshot,
    platform: Platform,
    task_id: Option<&str>,
    session_id: Option<&str>,
    role: Option<&str>,
    for_hook_restore: bool,
    active_subrepos: Option<&HashSet<String>>,
) -> (Option<StoredCapsuleRecord>, GitSnapshot, ResolveMeta) {
    let mut meta = ResolveMeta::default();
    let primary_scope = make_scope(platform, snap, task_id, session_id, role).scope_hash();
    if let Some(rec) = load_capsule_by_scope(state_db, &primary_scope) {
        return (Some(rec), snap.clone(), meta);
    }

    let is_multi_container =
        !snap.is_direct_git && !root.join(".git").exists() && !snap.sub_repos.is_empty();

    if is_multi_container
        && (task_id.is_some()
            || role.is_some()
            || session_id.filter(|s| *s != "default").is_some())
    {
        let mut hits: Vec<(bool, StoredCapsuleRecord, GitSnapshot, String)> = Vec::new();
        for sr in &snap.sub_repos {
            let child_root = std::fs::canonicalize(root.join(&sr.name))
                .unwrap_or_else(|_| root.join(&sr.name));
            let child_snap = GitSnapshot {
                repo_root: child_root.to_string_lossy().into_owned(),
                state_key: format!("{}::{}", child_root.display(), sr.branch),
                branch: sr.branch.clone(),
                head_sha: sr.head_sha.clone(),
                head_full_sha: String::new(),
                dirty_count: sr.dirty_count,
                sub_repos: Vec::new(),
                is_direct_git: true,
            };
            let ckey = make_scope(platform, &child_snap, task_id, session_id, role).scope_hash();
            if let Some(crec) = load_capsule_by_scope(state_db, &ckey) {
                let in_active = active_subrepos
                    .map(|a| a.contains(&sr.name))
                    .unwrap_or(false);
                hits.push((in_active, crec, child_snap, sr.name.clone()));
            }
        }
        if hits.len() == 1 {
            let (_, best_r, best_snap, _) = hits.remove(0);
            let cmp_snap = if Path::new(&best_r.repo_root).is_dir() && best_r.repo_root != snap.repo_root {
                git_snapshot(Path::new(&best_r.repo_root), false)
            } else {
                best_snap
            };
            return (Some(best_r), cmp_snap, meta);
        }
        if hits.len() > 1 {
            let active_only: Vec<_> = hits.iter().filter(|h| h.0).collect();
            if active_only.len() == 1 {
                let best_r = active_only[0].1.clone();
                let cmp_snap = if Path::new(&best_r.repo_root).is_dir() && best_r.repo_root != snap.repo_root {
                    git_snapshot(Path::new(&best_r.repo_root), false)
                } else {
                    active_only[0].2.clone()
                };
                return (Some(best_r), cmp_snap, meta);
            }
            // A01-C2: Ambiguous child capsules -> STOP immediately!
            meta.ambiguous = true;
            meta.ambiguous_repos = hits.into_iter().map(|h| h.3).collect();
            return (None, snap.clone(), meta);
        }
    }

    if task_id.is_some() || role.is_some() {
        return (None, snap.clone(), meta);
    }

    // Tier 3a: Workspace-default capsule at root
    if session_id.filter(|s| *s != "default").is_some() {
        let ws_key = make_scope(platform, snap, None, None, None).scope_hash();
        if let Some(ws_rec) = load_capsule_by_scope(state_db, &ws_key) {
            if !for_hook_restore || ws_rec.handoff {
                return (Some(ws_rec), snap.clone(), meta);
            }
        }
    }

    if !is_multi_container {
        return (None, snap.clone(), meta);
    }

    // Tier 3b: Workspace-default capsule inside child sub-repos
    let now = now_unix_secs();
    let mut ws_hits: Vec<(String, StoredCapsuleRecord)> = Vec::new();
    for sr in &snap.sub_repos {
        if let Some(act) = active_subrepos {
            if !act.contains(&sr.name) {
                continue;
            }
        }
        let child_root =
            std::fs::canonicalize(root.join(&sr.name)).unwrap_or_else(|_| root.join(&sr.name));
        let child_snap = GitSnapshot {
            repo_root: child_root.to_string_lossy().into_owned(),
            state_key: format!("{}::{}", child_root.display(), sr.branch),
            branch: sr.branch.clone(),
            head_sha: sr.head_sha.clone(),
            head_full_sha: String::new(),
            dirty_count: sr.dirty_count,
            sub_repos: Vec::new(),
            is_direct_git: true,
        };
        let ckey = make_scope(platform, &child_snap, None, None, None).scope_hash();
        if let Some(crec) = load_capsule_by_scope(state_db, &ckey) {
            if for_hook_restore
                && (!crec.handoff || (now - crec.saved_at) > (AUTO_EXPIRE_SECONDS as f64))
            {
                continue;
            }
            ws_hits.push((sr.name.clone(), crec));
        }
    }

    if ws_hits.len() > 1 {
        meta.ambiguous = true;
        meta.ambiguous_repos = ws_hits.into_iter().map(|h| h.0).collect();
        return (None, snap.clone(), meta);
    }
    if let Some((sr_name, best_rec)) = ws_hits.into_iter().next() {
        if for_hook_restore {
            let single = snap.sub_repos.len() == 1;
            let traced = active_subrepos.map(|a| a.contains(&sr_name)).unwrap_or(false);
            if !(single || traced) {
                return (None, snap.clone(), meta);
            }
        }
        let cmp_snap = if Path::new(&best_rec.repo_root).is_dir() && best_rec.repo_root != snap.repo_root {
            git_snapshot(Path::new(&best_rec.repo_root), false)
        } else {
            snap.clone()
        };
        return (Some(best_rec), cmp_snap, meta);
    }

    (None, snap.clone(), meta)
}

pub fn clear_capsule_and_shadow(
    storage: &StorageManager,
    snap: &GitSnapshot,
    platform: Platform,
    task_id: Option<&str>,
    session_id: Option<&str>,
    role: Option<&str>,
) -> Result<(bool, Option<StoredCapsuleRecord>), AnchorError> {
    let scope_key = make_scope(platform, snap, task_id, session_id, role).scope_hash();
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)?;
    let prev = load_capsule_by_scope(&sdb, &scope_key);
    let deleted = sdb
        .conn()
        .execute("DELETE FROM anchor_capsules WHERE scope_key = ?1", params![&scope_key])?;
    if let Ok(cdb) = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL) {
        let _ = cdb
            .conn()
            .execute("DELETE FROM anchor_shadow_state WHERE scope_key = ?1", params![&scope_key]);
    }
    Ok((deleted > 0, prev))
}
