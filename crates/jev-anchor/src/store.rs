use crate::capsule::{
    audit_capsule, render_capsule_markdown, validate_and_render_capsule, verify_pins_with_resolver,
    AnchorCapsule, AuditResult, RenderProvenance, CURRENT_RENDER_VERSION,
};
use crate::meter::AdaptiveMeterState;
use crate::shadow::ShadowState;
use crate::transcript::{detect_live_transcript_bytes, scan_antigravity_transcript};
use crate::{AnchorError, AUTO_EXPIRE_SECONDS};
use jev_core::git::{git_snapshot, GitSnapshot};
use jev_core::{
    clean_scope_token, framed_blake3_hex, now_unix_secs, AnchorScopeKind, AnchorScopeV2,
    HostSessionKey, Platform,
};
use jev_judgment::DecisionBackend;
use jev_storage::{CacheDb, LockWaitBudget, StateDb, StorageManager};
use rusqlite::{params, Row, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TOKEN_SEQ: AtomicU64 = AtomicU64::new(1);

fn clean_opt_nonempty(val: Option<&str>) -> Option<String> {
    let s = val?.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

fn generate_unique_token(domain: &[u8], scope_key: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let seq = TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
    framed_blake3_hex(&[
        (b"DOM", domain),
        (b"NS", &nanos.to_le_bytes()),
        (b"PID", &pid.to_le_bytes()),
        (b"SEQ", &seq.to_le_bytes()),
        (b"SK", scope_key.as_bytes()),
    ])
}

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
    #[serde(default)]
    pub checkpoint_id: String,
    #[serde(default = "default_legacy_scope_kind")]
    pub scope_kind: AnchorScopeKind,
    #[serde(default)]
    pub save_nonce: String,
    #[serde(default)]
    pub target_platform: Option<Platform>,
    #[serde(default)]
    pub target_session_id: Option<String>,
    #[serde(default)]
    pub claimed_from: Option<String>,
    #[serde(default = "default_render_version")]
    pub render_version: i64,
}

fn default_legacy_scope_kind() -> AnchorScopeKind {
    AnchorScopeKind::LegacyUnresolved
}

fn default_render_version() -> i64 {
    1
}

impl StoredCapsuleRecord {
    pub fn checkpoint_id_or_key(&self) -> &str {
        if self.checkpoint_id.trim().is_empty() {
            &self.scope_key
        } else {
            &self.checkpoint_id
        }
    }

    pub fn scope(&self) -> AnchorScopeV2 {
        AnchorScopeV2 {
            scope_kind: self.scope_kind,
            platform: self.platform,
            repo_root: self.repo_root.clone(),
            worktree_id: self.worktree_id.clone(),
            branch: clean_opt_nonempty(self.branch.as_deref()),
            session_id: clean_scope_token(self.session_id.as_deref()),
            task_id: clean_scope_token(self.task_id.as_deref()),
            role: clean_scope_token(self.role.as_deref()),
            target_platform: self.target_platform,
            target_session_id: clean_scope_token(self.target_session_id.as_deref()),
        }
    }

    pub fn render_provenance(&self) -> RenderProvenance {
        RenderProvenance {
            checkpoint_id: Some(self.checkpoint_id_or_key().to_string()),
            scope_kind: Some(self.scope_kind),
            platform: Some(self.platform),
            session_id: clean_scope_token(self.session_id.as_deref()),
            task_id: clean_scope_token(self.task_id.as_deref()),
            role: clean_scope_token(self.role.as_deref()),
            target_platform: self.target_platform,
            target_session_id: clean_scope_token(self.target_session_id.as_deref()),
            claimed_from: clean_opt_nonempty(self.claimed_from.as_deref()),
            legacy_unresolved: self.scope_kind == AnchorScopeKind::LegacyUnresolved,
        }
    }

    /// Always render from validated structured capsule data (`self.capsule`) rather than
    /// replaying legacy `rendered_markdown`, preventing historical banner bypass (`D1`).
    pub fn render_safe_markdown(&self) -> String {
        render_capsule_markdown(&self.capsule, &self.git_snapshot, Some(&self.render_provenance()))
    }

    pub fn is_fresh_at(&self, now: f64) -> bool {
        self.saved_at.is_finite() && (now - self.saved_at) <= (AUTO_EXPIRE_SECONDS as f64)
    }
}

#[derive(Debug, Clone, Default)]
pub struct ResolveMeta {
    pub ambiguous: bool,
    pub ambiguous_repos: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorLoadError {
    Sqlite(String),
    Decode(String),
    ScopeMismatch(String),
}

impl std::fmt::Display for AnchorLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sqlite(m) => write!(f, "sqlite error: {m}"),
            Self::Decode(m) => write!(f, "decode error: {m}"),
            Self::ScopeMismatch(m) => write!(f, "scope mismatch: {m}"),
        }
    }
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum AnchorLookupResult {
    FoundEligible {
        record: StoredCapsuleRecord,
        compare_snap: GitSnapshot,
    },
    ConfirmedAbsent,
    UnavailableOrUnreadable {
        reason: String,
    },
    Ambiguous {
        ambiguous_repos: Vec<String>,
        reason: String,
    },
    Ineligible {
        reason: String,
        expired_record: Option<StoredCapsuleRecord>,
        record: Option<StoredCapsuleRecord>,
        compare_snap: GitSnapshot,
    },
}

#[derive(Debug, Clone, Default)]
pub struct PersistOptions {
    pub verify_pins: bool,
    pub force: bool,
    pub handoff: bool,
    pub target_platform: Option<Platform>,
    pub target_session_id: Option<String>,
    pub source_kind: String,
}

const SELECT_CAPSULE_COLUMNS: &str = "scope_key, platform, repo_root, worktree_id, branch, task_id, session_id, role,
    handoff, needs_reinject, revision, source_kind, capsule_json, rendered_markdown,
    git_snapshot_json, jev_audit_json, injected_sessions, saved_at,
    checkpoint_id, scope_kind, save_nonce, target_platform, target_session_id, claimed_from, render_version";

fn decode_capsule_row(r: &Row<'_>) -> rusqlite::Result<Result<StoredCapsuleRecord, AnchorLoadError>> {
    let scope_key: String = r.get(0)?;
    let platform_s: String = r.get(1)?;
    let repo_root: String = r.get(2)?;
    let worktree_id: String = r.get(3)?;
    let branch: Option<String> = r.get(4)?;
    let task_id: Option<String> = r.get(5)?;
    let session_id: Option<String> = r.get(6)?;
    let role: Option<String> = r.get(7)?;
    let handoff: bool = r.get::<_, i64>(8)? != 0;
    let needs_reinject: bool = r.get::<_, i64>(9)? != 0;
    let revision: i64 = r.get(10)?;
    let source_kind: String = r.get(11)?;
    let capsule_json: String = r.get(12)?;
    let rendered_markdown: String = r.get(13)?;
    let git_snapshot_json: String = r.get(14)?;
    let jev_audit_json: String = r.get(15)?;
    let injected_sessions_json: String = r.get(16)?;
    let saved_at: f64 = r.get(17)?;
    let checkpoint_id: String = r.get(18)?;
    let scope_kind_s: String = r.get(19)?;
    let save_nonce: String = r.get(20)?;
    let target_platform_s: Option<String> = r.get(21)?;
    let target_session_id: Option<String> = r.get(22)?;
    let claimed_from: Option<String> = r.get(23)?;
    let render_version: i64 = r.get(24)?;

    let capsule: AnchorCapsule = match serde_json::from_str(&capsule_json) {
        Ok(v) => v,
        Err(e) => {
            return Ok(Err(AnchorLoadError::Decode(format!(
                "invalid capsule_json for '{scope_key}': {e}"
            ))))
        }
    };
    let git_snapshot: GitSnapshot = match serde_json::from_str(&git_snapshot_json) {
        Ok(v) => v,
        Err(e) => {
            return Ok(Err(AnchorLoadError::Decode(format!(
                "invalid git_snapshot_json for '{scope_key}': {e}"
            ))))
        }
    };
    let jev_audit: AuditResult = serde_json::from_str(&jev_audit_json).unwrap_or(AuditResult {
        status: "unknown".to_string(),
        ok: true,
        verified: false,
        failures: Vec::new(),
        scores: Default::default(),
        cost_usd: 0.0,
    });
    let injected_sessions: Vec<String> = if injected_sessions_json.trim().is_empty() {
        Vec::new()
    } else {
        match serde_json::from_str(&injected_sessions_json) {
            Ok(v) => v,
            Err(e) => {
                return Ok(Err(AnchorLoadError::Decode(format!(
                    "invalid injected_sessions for '{scope_key}': {e}"
                ))))
            }
        }
    };

    Ok(Ok(StoredCapsuleRecord {
        scope_key,
        platform: Platform::parse_lossy(&platform_s),
        repo_root,
        worktree_id,
        branch: clean_opt_nonempty(branch.as_deref()),
        task_id: clean_scope_token(task_id.as_deref()),
        session_id: clean_scope_token(session_id.as_deref()),
        role: clean_scope_token(role.as_deref()),
        handoff,
        needs_reinject,
        revision,
        source_kind,
        capsule,
        rendered_markdown,
        git_snapshot,
        jev_audit,
        injected_sessions,
        saved_at,
        checkpoint_id,
        scope_kind: AnchorScopeKind::parse_lossy(&scope_kind_s),
        save_nonce,
        target_platform: target_platform_s
            .as_deref()
            .and_then(|s| (!s.trim().is_empty()).then(|| Platform::parse_lossy(s))),
        target_session_id: clean_scope_token(target_session_id.as_deref()),
        claimed_from: clean_opt_nonempty(claimed_from.as_deref()),
        render_version,
    }))
}

pub fn verify_identity_columns_match(
    rec: &StoredCapsuleRecord,
    expected: &AnchorScopeV2,
) -> Result<(), String> {
    if rec.scope_kind != expected.scope_kind
        || rec.platform != expected.platform
        || rec.repo_root != expected.repo_root
        || rec.worktree_id != expected.worktree_id
        || clean_opt_nonempty(rec.branch.as_deref()) != expected.branch
        || clean_scope_token(rec.session_id.as_deref()) != expected.session_id
        || clean_scope_token(rec.task_id.as_deref()) != expected.task_id
        || clean_scope_token(rec.role.as_deref()) != expected.role
        || rec.target_platform != expected.target_platform
        || clean_scope_token(rec.target_session_id.as_deref()) != expected.target_session_id
    {
        return Err(format!(
            "scope_key '{}' identity mismatch: stored ({}, {}, {}, {}, {:?}, {:?}, {:?}, {:?}) vs expected ({}, {}, {}, {}, {:?}, {:?}, {:?}, {:?})",
            rec.scope_key,
            rec.scope_kind.as_str(),
            rec.platform,
            rec.repo_root,
            rec.worktree_id,
            rec.session_id,
            rec.task_id,
            rec.role,
            rec.target_session_id,
            expected.scope_kind.as_str(),
            expected.platform,
            expected.repo_root,
            expected.worktree_id,
            expected.session_id,
            expected.task_id,
            expected.role,
            expected.target_session_id,
        ));
    }
    Ok(())
}

pub fn make_scope(
    platform: Platform,
    snap: &GitSnapshot,
    task_id: Option<&str>,
    session_id: Option<&str>,
    role: Option<&str>,
) -> AnchorScopeV2 {
    if let Some(priv_scope) = clean_scope_token(session_id).and_then(|sid| {
        AnchorScopeV2::session_private(
            platform,
            &snap.repo_root,
            &snap.state_key,
            Some(&snap.branch),
            &sid,
            task_id,
            role,
        )
    }) {
        priv_scope
    } else {
        AnchorScopeV2::manual_unbound(
            platform,
            &snap.repo_root,
            &snap.state_key,
            Some(&snap.branch),
            task_id,
            role,
        )
    }
}

pub fn load_capsule_by_scope_checked(
    state_db: &StateDb,
    scope_key: &str,
    expected: Option<&AnchorScopeV2>,
) -> Result<Option<StoredCapsuleRecord>, AnchorLoadError> {
    let sql = format!("SELECT {SELECT_CAPSULE_COLUMNS} FROM anchor_capsules WHERE scope_key = ?1");
    let res = state_db
        .conn()
        .query_row(&sql, params![scope_key], decode_capsule_row);
    let rec = match res {
        Ok(Ok(rec)) => rec,
        Ok(Err(dec_err)) => return Err(dec_err),
        Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
        Err(e) => return Err(AnchorLoadError::Sqlite(e.to_string())),
    };
    if let Some(exp) = expected {
        if let Err(msg) = verify_identity_columns_match(&rec, exp) {
            return Err(AnchorLoadError::ScopeMismatch(msg));
        }
    }
    Ok(Some(rec))
}

pub fn load_capsule_by_scope(state_db: &StateDb, scope_key: &str) -> Option<StoredCapsuleRecord> {
    load_capsule_by_scope_checked(state_db, scope_key, None)
        .ok()
        .flatten()
}

pub fn load_capsule_by_id_or_key(state_db: &StateDb, id_or_key: &str) -> AnchorLookupResult {
    let trimmed = id_or_key.trim();
    if trimmed.is_empty() {
        return AnchorLookupResult::ConfirmedAbsent;
    }
    let sql = format!(
        "SELECT {SELECT_CAPSULE_COLUMNS} FROM anchor_capsules WHERE checkpoint_id = ?1 OR scope_key = ?1 ORDER BY saved_at DESC"
    );
    let mut stmt = match state_db.conn().prepare(&sql) {
        Ok(s) => s,
        Err(e) => {
            return AnchorLookupResult::UnavailableOrUnreadable {
                reason: e.to_string(),
            }
        }
    };
    let rows = match stmt.query_map(params![trimmed], decode_capsule_row) {
        Ok(r) => r,
        Err(e) => {
            return AnchorLookupResult::UnavailableOrUnreadable {
                reason: e.to_string(),
            }
        }
    };
    let mut recs = Vec::new();
    for item in rows {
        match item {
            Ok(Ok(rec)) => recs.push(rec),
            Ok(Err(e)) => {
                return AnchorLookupResult::UnavailableOrUnreadable {
                    reason: e.to_string(),
                }
            }
            Err(e) => {
                return AnchorLookupResult::UnavailableOrUnreadable {
                    reason: e.to_string(),
                }
            }
        }
    }
    if recs.is_empty() {
        return AnchorLookupResult::ConfirmedAbsent;
    }
    if recs.len() > 1 {
        return AnchorLookupResult::Ambiguous {
            ambiguous_repos: recs.iter().map(|r| r.repo_root.clone()).collect(),
            reason: format!("multiple checkpoints matched '{trimmed}'"),
        };
    }
    let rec = recs.remove(0);
    let cmp_snap = if !rec.repo_root.is_empty() && Path::new(&rec.repo_root).is_dir() {
        git_snapshot(Path::new(&rec.repo_root), false)
    } else {
        rec.git_snapshot.clone()
    };
    let now = now_unix_secs();
    if rec.scope_kind == AnchorScopeKind::LegacyUnresolved {
        return AnchorLookupResult::Ineligible {
            reason: "legacy_unresolved".to_string(),
            expired_record: (!rec.is_fresh_at(now)).then(|| rec.clone()),
            record: Some(rec),
            compare_snap: cmp_snap,
        };
    }
    if !rec.is_fresh_at(now) {
        return AnchorLookupResult::Ineligible {
            reason: "expired_manual_capsule".to_string(),
            expired_record: Some(rec.clone()),
            record: Some(rec),
            compare_snap: cmp_snap,
        };
    }
    AnchorLookupResult::FoundEligible {
        record: rec,
        compare_snap: cmp_snap,
    }
}

pub fn list_capsules(
    state_db: &StateDb,
    repo_root_filter: Option<&str>,
) -> Result<Vec<StoredCapsuleRecord>, AnchorError> {
    let sql = match repo_root_filter {
        Some(_) => format!(
            "SELECT {SELECT_CAPSULE_COLUMNS} FROM anchor_capsules WHERE repo_root = ?1 ORDER BY saved_at DESC"
        ),
        None => format!("SELECT {SELECT_CAPSULE_COLUMNS} FROM anchor_capsules ORDER BY saved_at DESC"),
    };
    let mut stmt = state_db.conn().prepare(&sql)?;
    let mut out = Vec::new();
    let rows = match repo_root_filter {
        Some(rr) => stmt.query_map(params![rr], decode_capsule_row)?,
        None => stmt.query_map([], decode_capsule_row)?,
    };
    for item in rows {
        match item? {
            Ok(rec) => out.push(rec),
            Err(e) => return Err(AnchorError::Unavailable(e.to_string())),
        }
    }
    Ok(out)
}

/// Collision-safe atomic capsule write inside `BEGIN IMMEDIATE` (`D4`).
/// Refuses to overwrite if the existing row's identity columns differ from `expected`.
pub fn save_capsule_atomic(
    state_db: &mut StateDb,
    rec: &mut StoredCapsuleRecord,
    expected: &AnchorScopeV2,
    preserve_reinject_flags: bool,
) -> Result<(), AnchorError> {
    let sql_select =
        format!("SELECT {SELECT_CAPSULE_COLUMNS} FROM anchor_capsules WHERE scope_key = ?1");
    let tx = state_db
        .conn_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)?;

    let existing = tx.query_row(&sql_select, params![&rec.scope_key], decode_capsule_row);
    match existing {
        Ok(Ok(old)) => {
            if let Err(msg) = verify_identity_columns_match(&old, expected) {
                return Err(AnchorError::ScopeCollision(msg));
            }
            rec.revision = old.revision + 1;
            if !old.checkpoint_id.trim().is_empty() {
                rec.checkpoint_id = old.checkpoint_id;
            } else if rec.checkpoint_id.trim().is_empty() {
                rec.checkpoint_id =
                    format!("chk_{}", &generate_unique_token(b"CHK", &rec.scope_key)[..16]);
            }
        }
        Ok(Err(e)) => {
            return Err(AnchorError::ScopeCollision(format!(
                "existing record at scope_key '{}' cannot be verified: {e}",
                rec.scope_key
            )));
        }
        Err(rusqlite::Error::QueryReturnedNoRows) => {
            rec.revision = 1;
            if rec.checkpoint_id.trim().is_empty() {
                rec.checkpoint_id =
                    format!("chk_{}", &generate_unique_token(b"CHK", &rec.scope_key)[..16]);
            }
        }
        Err(e) => return Err(AnchorError::Sqlite(e)),
    }

    rec.save_nonce = generate_unique_token(b"NONCE", &rec.scope_key)[..32].to_string();
    rec.render_version = CURRENT_RENDER_VERSION;
    if !preserve_reinject_flags {
        rec.needs_reinject = false;
        rec.injected_sessions.clear();
    }

    tx.execute(
        "INSERT INTO anchor_capsules
         (scope_key, platform, repo_root, worktree_id, branch, task_id, session_id, role,
          handoff, needs_reinject, revision, source_kind, capsule_json, rendered_markdown,
          git_snapshot_json, jev_audit_json, injected_sessions, saved_at,
          checkpoint_id, scope_kind, save_nonce, target_platform, target_session_id,
          claimed_from, render_version)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25)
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
           saved_at = excluded.saved_at,
           checkpoint_id = excluded.checkpoint_id,
           scope_kind = excluded.scope_kind,
           save_nonce = excluded.save_nonce,
           target_platform = excluded.target_platform,
           target_session_id = excluded.target_session_id,
           claimed_from = excluded.claimed_from,
           render_version = excluded.render_version",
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
            &rec.checkpoint_id,
            rec.scope_kind.as_str(),
            &rec.save_nonce,
            rec.target_platform.map(|p| p.as_str().to_string()),
            &rec.target_session_id,
            &rec.claimed_from,
            rec.render_version,
        ],
    )?;
    tx.commit()?;
    Ok(())
}

type StoredIdentityTuple = (
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// Legacy signature preserved only for direct unit tests inspecting non-collision writes;
/// checks column identity match via `AnchorScopeV2`-derived expected scope when `scope_kind != LegacyUnresolved`.
pub fn upsert_capsule_record(state_db: &StateDb, rec: &StoredCapsuleRecord) -> Result<(), AnchorError> {
    let row: Option<StoredIdentityTuple> = state_db
        .conn()
        .query_row(
            "SELECT scope_kind, platform, repo_root, worktree_id, branch, session_id, task_id, role, target_platform, target_session_id
             FROM anchor_capsules WHERE scope_key = ?1",
            params![&rec.scope_key],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                ))
            },
        )
        .ok();
    if let Some((sk, pl, rr, wt, br, sid, tid, rl, tpl, tsid)) = row {
        if AnchorScopeKind::parse_lossy(&sk) != rec.scope_kind
            || Platform::parse_lossy(&pl) != rec.platform
            || rr != rec.repo_root
            || wt != rec.worktree_id
            || clean_opt_nonempty(br.as_deref()) != clean_opt_nonempty(rec.branch.as_deref())
            || clean_scope_token(sid.as_deref()) != clean_scope_token(rec.session_id.as_deref())
            || clean_scope_token(tid.as_deref()) != clean_scope_token(rec.task_id.as_deref())
            || clean_scope_token(rl.as_deref()) != clean_scope_token(rec.role.as_deref())
            || tpl
                .as_deref()
                .and_then(|s| (!s.trim().is_empty()).then(|| Platform::parse_lossy(s)))
                != rec.target_platform
            || clean_scope_token(tsid.as_deref()) != clean_scope_token(rec.target_session_id.as_deref())
        {
            return Err(AnchorError::ScopeCollision(format!(
                "refusing upsert for '{}' due to stored identity mismatch",
                rec.scope_key
            )));
        }
    }

    let chk_id = if rec.checkpoint_id.trim().is_empty() {
        format!("chk_{}", &generate_unique_token(b"CHK", &rec.scope_key)[..16])
    } else {
        rec.checkpoint_id.clone()
    };
    let nonce = if rec.save_nonce.trim().is_empty() {
        generate_unique_token(b"NONCE", &rec.scope_key)[..32].to_string()
    } else {
        rec.save_nonce.clone()
    };
    state_db.conn().execute(
        "INSERT INTO anchor_capsules
         (scope_key, platform, repo_root, worktree_id, branch, task_id, session_id, role,
          handoff, needs_reinject, revision, source_kind, capsule_json, rendered_markdown,
          git_snapshot_json, jev_audit_json, injected_sessions, saved_at,
          checkpoint_id, scope_kind, save_nonce, target_platform, target_session_id,
          claimed_from, render_version)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25)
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
           saved_at = excluded.saved_at,
           checkpoint_id = excluded.checkpoint_id,
           scope_kind = excluded.scope_kind,
           save_nonce = excluded.save_nonce,
           target_platform = excluded.target_platform,
           target_session_id = excluded.target_session_id,
           claimed_from = excluded.claimed_from,
           render_version = excluded.render_version",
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
            &chk_id,
            rec.scope_kind.as_str(),
            &nonce,
            rec.target_platform.map(|p| p.as_str().to_string()),
            &rec.target_session_id,
            &rec.claimed_from,
            rec.render_version,
        ],
    )?;
    Ok(())
}

/// CAS helper: mark `needs_reinject = 1` on exact `(scope_key, revision, save_nonce)` during `CompactBefore`/`CompactAfter`.
pub fn mark_capsule_needs_reinject(
    state_db: &StateDb,
    scope_key: &str,
    expected_revision: i64,
    expected_save_nonce: &str,
) -> Result<bool, AnchorError> {
    let changed = state_db.conn().execute(
        "UPDATE anchor_capsules SET needs_reinject = 1
         WHERE scope_key = ?1 AND revision = ?2 AND save_nonce = ?3",
        params![scope_key, expected_revision, expected_save_nonce],
    )?;
    Ok(changed > 0)
}

/// Post-emit CAS helper (`D5`): clear `needs_reinject` and record `recipient_session_id`
/// ONLY if `(scope_key, revision, save_nonce)` still matches what `prepare_hook_response` read.
pub fn commit_capsule_emitted_cas(
    state_db: &mut StateDb,
    scope_key: &str,
    expected_revision: i64,
    expected_save_nonce: &str,
    recipient_session_id: &str,
) -> Result<bool, AnchorError> {
    let tx = state_db
        .conn_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    let existing: Option<String> = match tx.query_row(
        "SELECT injected_sessions FROM anchor_capsules WHERE scope_key = ?1 AND revision = ?2 AND save_nonce = ?3",
        params![scope_key, expected_revision, expected_save_nonce],
        |r| r.get(0),
    ) {
        Ok(s) => Some(s),
        Err(rusqlite::Error::QueryReturnedNoRows) => None,
        Err(e) => return Err(AnchorError::Sqlite(e)),
    };
    let Some(inj_raw) = existing else {
        return Ok(false);
    };
    let mut injected: Vec<String> = serde_json::from_str(&inj_raw).unwrap_or_default();
    if let Some(clean_sid) = clean_scope_token(Some(recipient_session_id)) {
        if !injected.contains(&clean_sid) {
            injected.push(clean_sid);
            if injected.len() > 8 {
                let d = injected.len() - 8;
                injected.drain(..d);
            }
        }
    }
    let inj_json = serde_json::to_string(&injected)?;
    let changed = tx.execute(
        "UPDATE anchor_capsules SET needs_reinject = 0, injected_sessions = ?1
         WHERE scope_key = ?2 AND revision = ?3 AND save_nonce = ?4",
        params![inj_json, scope_key, expected_revision, expected_save_nonce],
    )?;
    tx.commit()?;
    Ok(changed > 0)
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
    persist_validated_capsule_v2(
        storage,
        root,
        snap,
        payload,
        platform,
        task_id,
        session_id,
        role,
        PersistOptions {
            verify_pins: verify_pins_flag,
            force,
            handoff: handoff_flag,
            target_platform: None,
            target_session_id: None,
            source_kind: source_kind.to_string(),
        },
        backend,
        resolver,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn persist_validated_capsule_v2(
    storage: &StorageManager,
    root: &Path,
    snap: &GitSnapshot,
    payload: &Value,
    platform: Platform,
    task_id: Option<&str>,
    session_id: Option<&str>,
    role: Option<&str>,
    opts: PersistOptions,
    backend: Option<&dyn DecisionBackend>,
    resolver: &dyn jev_symbol::AnchorResolver,
) -> Result<StoredCapsuleRecord, AnchorError> {
    let clean_task = clean_scope_token(task_id);
    let clean_session = clean_scope_token(session_id);
    let clean_role = clean_scope_token(role);
    let clean_target_sess = clean_scope_token(opts.target_session_id.as_deref());

    let (scope, is_targeted) = match (opts.target_platform, clean_target_sess.as_deref()) {
        (Some(tp), Some(ts)) => {
            let sc = AnchorScopeV2::targeted_handoff(
                platform,
                &snap.repo_root,
                &snap.state_key,
                Some(&snap.branch),
                clean_session.as_deref(),
                clean_task.as_deref(),
                clean_role.as_deref(),
                tp,
                ts,
            )
            .ok_or_else(|| {
                AnchorError::InvalidSchema(
                    "--target-session must be a non-empty, non-default session identifier."
                        .to_string(),
                )
            })?;
            (sc, true)
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(AnchorError::InvalidSchema(
                "--target-platform and --target-session must both be provided together (with a non-default target session)."
                    .to_string(),
            ));
        }
        (None, None) => {
            if let Some(ref sid) = clean_session {
                let sc = AnchorScopeV2::session_private(
                    platform,
                    &snap.repo_root,
                    &snap.state_key,
                    Some(&snap.branch),
                    sid,
                    clean_task.as_deref(),
                    clean_role.as_deref(),
                )
                .ok_or_else(|| {
                    AnchorError::InvalidSchema("invalid session identifier".to_string())
                })?;
                (sc, false)
            } else {
                (
                    AnchorScopeV2::manual_unbound(
                        platform,
                        &snap.repo_root,
                        &snap.state_key,
                        Some(&snap.branch),
                        clean_task.as_deref(),
                        clean_role.as_deref(),
                    ),
                    false,
                )
            }
        }
    };

    let (capsule, rendered) = validate_and_render_capsule(payload, snap)?;
    if opts.verify_pins {
        verify_pins_with_resolver(root, &capsule.pinned_locations, resolver)?;
    }

    let audit = audit_capsule(&capsule, Some(root), backend);
    if !audit.ok && !opts.force {
        return Err(AnchorError::QualityRejected(format!(
            "JEV quality gate rejected vague/bloated anchor: {}",
            audit.failures.join("; ")
        )));
    }

    let scope_key = scope.scope_hash();
    let mut sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)?;
    let handoff_ready = opts.handoff || is_targeted;
    let source_kind = if opts.source_kind.trim().is_empty() {
        "manual".to_string()
    } else {
        opts.source_kind
    };

    let mut rec = StoredCapsuleRecord {
        scope_key: scope_key.clone(),
        platform: scope.platform,
        repo_root: scope.repo_root.clone(),
        worktree_id: scope.worktree_id.clone(),
        branch: scope.branch.clone(),
        task_id: scope.task_id.clone(),
        session_id: scope.session_id.clone(),
        role: scope.role.clone(),
        handoff: handoff_ready,
        needs_reinject: false,
        revision: 1,
        source_kind,
        capsule,
        rendered_markdown: rendered,
        git_snapshot: snap.clone(),
        jev_audit: audit,
        injected_sessions: Vec::new(),
        saved_at: now_unix_secs(),
        checkpoint_id: String::new(),
        scope_kind: scope.scope_kind,
        save_nonce: String::new(),
        target_platform: scope.target_platform,
        target_session_id: scope.target_session_id.clone(),
        claimed_from: None,
        render_version: CURRENT_RENDER_VERSION,
    };
    save_capsule_atomic(&mut sdb, &mut rec, &scope, false)?;

    // Reset meter epoch counters & clear shadow reinject ONLY for clean same-session private saves.
    if !is_targeted {
        if let Some(ref sid) = clean_session {
            if let Ok(cdb) = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL) {
                let mut meter = load_meter(&cdb, platform, sid);
                meter.reset_epoch_counters();
                let (t_path, t_bytes) = detect_live_transcript_bytes(None, Some(sid.as_str()), true);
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
        }
    }

    Ok(rec)
}

#[allow(clippy::too_many_arguments)]
fn find_targeted_handoff_candidates(
    state_db: &StateDb,
    snap: &GitSnapshot,
    target_platform: Platform,
    target_session_id: &str,
    task_id: Option<&str>,
    role: Option<&str>,
    for_hook_restore: bool,
) -> Result<Vec<StoredCapsuleRecord>, AnchorLoadError> {
    let sql = format!(
        "SELECT {SELECT_CAPSULE_COLUMNS} FROM anchor_capsules
         WHERE scope_kind = 'targeted_handoff'
           AND target_platform = ?1
           AND target_session_id = ?2
           AND repo_root = ?3
           AND worktree_id = ?4
         ORDER BY saved_at DESC"
    );
    let mut stmt = state_db
        .conn()
        .prepare(&sql)
        .map_err(|e| AnchorLoadError::Sqlite(e.to_string()))?;
    let rows = stmt
        .query_map(
            params![
                target_platform.as_str(),
                target_session_id,
                &snap.repo_root,
                &snap.state_key
            ],
            decode_capsule_row,
        )
        .map_err(|e| AnchorLoadError::Sqlite(e.to_string()))?;

    let expected_branch = clean_opt_nonempty(Some(&snap.branch));
    let expected_task = clean_scope_token(task_id);
    let expected_role = clean_scope_token(role);
    let mut out = Vec::new();
    for item in rows {
        let rec = match item {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return Err(e),
            Err(e) => return Err(AnchorLoadError::Sqlite(e.to_string())),
        };
        if clean_opt_nonempty(rec.branch.as_deref()) != expected_branch
            || clean_scope_token(rec.task_id.as_deref()) != expected_task
            || clean_scope_token(rec.role.as_deref()) != expected_role
        {
            continue;
        }
        if for_hook_restore && rec.injected_sessions.iter().any(|s| s == target_session_id) {
            continue;
        }
        out.push(rec);
    }
    Ok(out)
}

/// Strict 5-outcome anchor resolver separating absent vs DB-unavailable vs ambiguous vs ineligible (`D3`/`D4`).
#[allow(clippy::too_many_arguments)]
pub fn resolve_anchor_lookup(
    state_db: Result<&StateDb, &str>,
    root: &Path,
    snap: &GitSnapshot,
    platform: Platform,
    task_id: Option<&str>,
    session_id: Option<&str>,
    role: Option<&str>,
    identity_conflict: bool,
    for_hook_restore: bool,
    active_subrepos: Option<&HashSet<String>>,
) -> AnchorLookupResult {
    let sdb = match state_db {
        Ok(db) => db,
        Err(reason) => {
            return AnchorLookupResult::UnavailableOrUnreadable {
                reason: reason.to_string(),
            }
        }
    };
    if identity_conflict {
        return AnchorLookupResult::Ambiguous {
            ambiguous_repos: Vec::new(),
            reason: "conflicting session identifiers in hook payload".to_string(),
        };
    }

    let clean_task = clean_scope_token(task_id);
    let clean_session = clean_scope_token(session_id);
    let clean_role = clean_scope_token(role);
    let now = now_unix_secs();

    if for_hook_restore {
        let Some(sid) = clean_session.as_deref() else {
            return AnchorLookupResult::Ineligible {
                reason: "missing_or_default_session_id".to_string(),
                expired_record: None,
                record: None,
                compare_snap: snap.clone(),
            };
        };

        let mut expired_manual: Option<(StoredCapsuleRecord, GitSnapshot)> = None;

        // 1. Primary exact `SessionPrivate` scope at root
        let primary_scope = AnchorScopeV2::session_private(
            platform,
            &snap.repo_root,
            &snap.state_key,
            Some(&snap.branch),
            sid,
            clean_task.as_deref(),
            clean_role.as_deref(),
        )
        .expect("clean non-empty session_id");

        match load_capsule_by_scope_checked(sdb, &primary_scope.scope_hash(), Some(&primary_scope)) {
            Ok(Some(rec)) => {
                if rec.scope_kind != AnchorScopeKind::SessionPrivate {
                    return AnchorLookupResult::Ineligible {
                        reason: format!("non_private_scope:{}", rec.scope_kind.as_str()),
                        expired_record: None,
                        record: Some(rec),
                        compare_snap: snap.clone(),
                    };
                }
                if rec.is_fresh_at(now) {
                    return AnchorLookupResult::FoundEligible {
                        record: rec,
                        compare_snap: snap.clone(),
                    };
                }
                expired_manual = Some((rec, snap.clone()));
            }
            Ok(None) => {}
            Err(AnchorLoadError::ScopeMismatch(msg)) => {
                return AnchorLookupResult::Ambiguous {
                    ambiguous_repos: Vec::new(),
                    reason: msg,
                }
            }
            Err(AnchorLoadError::Sqlite(msg) | AnchorLoadError::Decode(msg)) => {
                return AnchorLookupResult::UnavailableOrUnreadable { reason: msg }
            }
        }

        // 2. Explicit `TargetedHandoff` targeting `(platform, sid)` at root
        match find_targeted_handoff_candidates(
            sdb,
            snap,
            platform,
            sid,
            clean_task.as_deref(),
            clean_role.as_deref(),
            true,
        ) {
            Ok(cands) => {
                let fresh: Vec<_> = cands.iter().filter(|r| r.is_fresh_at(now)).cloned().collect();
                if fresh.len() > 1 {
                    return AnchorLookupResult::Ambiguous {
                        ambiguous_repos: vec![snap.repo_root.clone()],
                        reason: "multiple fresh targeted_handoff records matched session".to_string(),
                    };
                }
                if let Some(rec) = fresh.into_iter().next() {
                    return AnchorLookupResult::FoundEligible {
                        record: rec,
                        compare_snap: snap.clone(),
                    };
                }
                if expired_manual.is_none() {
                    if let Some(exp) = cands.into_iter().next() {
                        expired_manual = Some((exp, snap.clone()));
                    }
                }
            }
            Err(AnchorLoadError::ScopeMismatch(msg)) => {
                return AnchorLookupResult::Ambiguous {
                    ambiguous_repos: Vec::new(),
                    reason: msg,
                }
            }
            Err(AnchorLoadError::Sqlite(msg) | AnchorLoadError::Decode(msg)) => {
                return AnchorLookupResult::UnavailableOrUnreadable { reason: msg }
            }
        }

        // 3. Multi-repo workspace container: check child sub-repos ONLY for SessionPrivate / TargetedHandoff (ZERO workspace-default Tier 3 broadcast!)
        let is_multi_container =
            !snap.is_direct_git && !root.join(".git").exists() && !snap.sub_repos.is_empty();
        if is_multi_container {
            let mut hits: Vec<(bool, StoredCapsuleRecord, GitSnapshot, String)> = Vec::new();
            let mut expired_child: Option<(StoredCapsuleRecord, GitSnapshot)> = None;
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
                let c_scope = AnchorScopeV2::session_private(
                    platform,
                    &child_snap.repo_root,
                    &child_snap.state_key,
                    Some(&child_snap.branch),
                    sid,
                    clean_task.as_deref(),
                    clean_role.as_deref(),
                )
                .expect("clean non-empty session_id");
                let in_active = active_subrepos
                    .map(|a| a.contains(&sr.name))
                    .unwrap_or(false);

                match load_capsule_by_scope_checked(sdb, &c_scope.scope_hash(), Some(&c_scope)) {
                    Ok(Some(crec)) => {
                        if crec.is_fresh_at(now) {
                            hits.push((in_active, crec, child_snap.clone(), sr.name.clone()));
                        } else if expired_child.is_none() {
                            expired_child = Some((crec, child_snap.clone()));
                        }
                    }
                    Ok(None) => {}
                    Err(AnchorLoadError::ScopeMismatch(msg)) => {
                        return AnchorLookupResult::Ambiguous {
                            ambiguous_repos: vec![sr.name.clone()],
                            reason: msg,
                        }
                    }
                    Err(AnchorLoadError::Sqlite(msg) | AnchorLoadError::Decode(msg)) => {
                        return AnchorLookupResult::UnavailableOrUnreadable { reason: msg }
                    }
                }

                match find_targeted_handoff_candidates(
                    sdb,
                    &child_snap,
                    platform,
                    sid,
                    clean_task.as_deref(),
                    clean_role.as_deref(),
                    true,
                ) {
                    Ok(cands) => {
                        for crec in cands {
                            if crec.is_fresh_at(now) {
                                hits.push((in_active, crec, child_snap.clone(), sr.name.clone()));
                            } else if expired_child.is_none() {
                                expired_child = Some((crec, child_snap.clone()));
                            }
                        }
                    }
                    Err(AnchorLoadError::ScopeMismatch(msg)) => {
                        return AnchorLookupResult::Ambiguous {
                            ambiguous_repos: vec![sr.name.clone()],
                            reason: msg,
                        }
                    }
                    Err(AnchorLoadError::Sqlite(msg) | AnchorLoadError::Decode(msg)) => {
                        return AnchorLookupResult::UnavailableOrUnreadable { reason: msg }
                    }
                }
            }

            if hits.len() == 1 {
                let (_, best_r, best_snap, _) = hits.remove(0);
                let cmp_snap = if Path::new(&best_r.repo_root).is_dir()
                    && best_r.repo_root != snap.repo_root
                {
                    git_snapshot(Path::new(&best_r.repo_root), false)
                } else {
                    best_snap
                };
                return AnchorLookupResult::FoundEligible {
                    record: best_r,
                    compare_snap: cmp_snap,
                };
            }
            if hits.len() > 1 {
                let active_only: Vec<_> = hits.iter().filter(|h| h.0).collect();
                if active_only.len() == 1 {
                    let best_r = active_only[0].1.clone();
                    let cmp_snap = if Path::new(&best_r.repo_root).is_dir()
                        && best_r.repo_root != snap.repo_root
                    {
                        git_snapshot(Path::new(&best_r.repo_root), false)
                    } else {
                        active_only[0].2.clone()
                    };
                    return AnchorLookupResult::FoundEligible {
                        record: best_r,
                        compare_snap: cmp_snap,
                    };
                }
                return AnchorLookupResult::Ambiguous {
                    ambiguous_repos: hits.into_iter().map(|h| h.3).collect(),
                    reason: "ambiguous child capsules across workspace sub-repos".to_string(),
                };
            }
            if expired_manual.is_none() {
                expired_manual = expired_child;
            }
        }

        if let Some((exp, cmp)) = expired_manual {
            return AnchorLookupResult::Ineligible {
                reason: "expired_manual_capsule".to_string(),
                expired_record: Some(exp.clone()),
                record: Some(exp),
                compare_snap: cmp,
            };
        }

        return AnchorLookupResult::ConfirmedAbsent;
    }

    // Read-only CLI `show` / `status` path (`for_hook_restore == false`)
    let primary_scope = make_scope(
        platform,
        snap,
        clean_task.as_deref(),
        clean_session.as_deref(),
        clean_role.as_deref(),
    );
    match load_capsule_by_scope_checked(sdb, &primary_scope.scope_hash(), Some(&primary_scope)) {
        Ok(Some(rec)) => {
            if rec.is_fresh_at(now) {
                return AnchorLookupResult::FoundEligible {
                    record: rec,
                    compare_snap: snap.clone(),
                };
            }
            return AnchorLookupResult::Ineligible {
                reason: "expired_manual_capsule".to_string(),
                expired_record: Some(rec.clone()),
                record: Some(rec),
                compare_snap: snap.clone(),
            };
        }
        Ok(None) => {}
        Err(AnchorLoadError::ScopeMismatch(msg)) => {
            return AnchorLookupResult::Ambiguous {
                ambiguous_repos: Vec::new(),
                reason: msg,
            }
        }
        Err(AnchorLoadError::Sqlite(msg) | AnchorLoadError::Decode(msg)) => {
            return AnchorLookupResult::UnavailableOrUnreadable { reason: msg }
        }
    }

    if let Some(sid) = clean_session.as_deref() {
        match find_targeted_handoff_candidates(
            sdb,
            snap,
            platform,
            sid,
            clean_task.as_deref(),
            clean_role.as_deref(),
            false,
        ) {
            Ok(cands) if cands.len() == 1 => {
                let rec = cands.into_iter().next().unwrap();
                if rec.is_fresh_at(now) {
                    return AnchorLookupResult::FoundEligible {
                        record: rec,
                        compare_snap: snap.clone(),
                    };
                }
                return AnchorLookupResult::Ineligible {
                    reason: "expired_manual_capsule".to_string(),
                    expired_record: Some(rec.clone()),
                    record: Some(rec),
                    compare_snap: snap.clone(),
                };
            }
            Ok(cands) if cands.len() > 1 => {
                return AnchorLookupResult::Ambiguous {
                    ambiguous_repos: vec![snap.repo_root.clone()],
                    reason: "multiple targeted_handoff records matched query".to_string(),
                };
            }
            Ok(_) => {}
            Err(AnchorLoadError::ScopeMismatch(msg)) => {
                return AnchorLookupResult::Ambiguous {
                    ambiguous_repos: Vec::new(),
                    reason: msg,
                }
            }
            Err(AnchorLoadError::Sqlite(msg) | AnchorLoadError::Decode(msg)) => {
                return AnchorLookupResult::UnavailableOrUnreadable { reason: msg }
            }
        }
    }

    let is_multi_container =
        !snap.is_direct_git && !root.join(".git").exists() && !snap.sub_repos.is_empty();
    if is_multi_container {
        let mut hits: Vec<(StoredCapsuleRecord, GitSnapshot, String)> = Vec::new();
        for sr in &snap.sub_repos {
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
            let c_scope = make_scope(
                platform,
                &child_snap,
                clean_task.as_deref(),
                clean_session.as_deref(),
                clean_role.as_deref(),
            );
            match load_capsule_by_scope_checked(sdb, &c_scope.scope_hash(), Some(&c_scope)) {
                Ok(Some(crec)) => {
                    hits.push((crec, child_snap.clone(), sr.name.clone()));
                }
                Ok(None) => {}
                Err(AnchorLoadError::ScopeMismatch(msg)) => {
                    return AnchorLookupResult::Ambiguous {
                        ambiguous_repos: vec![sr.name.clone()],
                        reason: msg,
                    }
                }
                Err(AnchorLoadError::Sqlite(msg) | AnchorLoadError::Decode(msg)) => {
                    return AnchorLookupResult::UnavailableOrUnreadable { reason: msg }
                }
            }
        }
        if hits.len() == 1 {
            let (rec, best_snap, _) = hits.remove(0);
            let cmp_snap =
                if Path::new(&rec.repo_root).is_dir() && rec.repo_root != snap.repo_root {
                    git_snapshot(Path::new(&rec.repo_root), false)
                } else {
                    best_snap
                };
            if rec.is_fresh_at(now) {
                return AnchorLookupResult::FoundEligible {
                    record: rec,
                    compare_snap: cmp_snap,
                };
            }
            return AnchorLookupResult::Ineligible {
                reason: "expired_manual_capsule".to_string(),
                expired_record: Some(rec.clone()),
                record: Some(rec),
                compare_snap: cmp_snap,
            };
        }
        if hits.len() > 1 {
            return AnchorLookupResult::Ambiguous {
                ambiguous_repos: hits.into_iter().map(|h| h.2).collect(),
                reason: "ambiguous child capsules across workspace sub-repos".to_string(),
            };
        }
    }

    AnchorLookupResult::ConfirmedAbsent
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
    match resolve_anchor_lookup(
        Ok(state_db),
        root,
        snap,
        platform,
        task_id,
        session_id,
        role,
        false,
        for_hook_restore,
        active_subrepos,
    ) {
        AnchorLookupResult::FoundEligible {
            record,
            compare_snap,
        } => (Some(record), compare_snap, ResolveMeta::default()),
        AnchorLookupResult::Ineligible {
            record: Some(rec),
            compare_snap,
            ..
        } if !for_hook_restore => (Some(rec), compare_snap, ResolveMeta::default()),
        AnchorLookupResult::Ambiguous {
            ambiguous_repos, ..
        } => (
            None,
            snap.clone(),
            ResolveMeta {
                ambiguous: true,
                ambiguous_repos,
            },
        ),
        _ => (None, snap.clone(), ResolveMeta::default()),
    }
}

/// Explicitly claim an existing checkpoint (by `checkpoint_id` or `scope_key`) into the receiving session's `SessionPrivate` scope.
#[allow(clippy::too_many_arguments)]
pub fn claim_capsule_into_scope(
    storage: &StorageManager,
    id_or_key: &str,
    snap: &GitSnapshot,
    platform: Platform,
    session_id: &str,
    task_id: Option<&str>,
    role: Option<&str>,
) -> Result<StoredCapsuleRecord, AnchorError> {
    let clean_sid = clean_scope_token(Some(session_id)).ok_or_else(|| {
        AnchorError::InvalidSchema(
            "anchor claim requires a valid non-empty, non-default session_id (--session or host session env)."
                .to_string(),
        )
    })?;
    let clean_task = clean_scope_token(task_id);
    let clean_role = clean_scope_token(role);
    let mut sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)?;
    let source = match load_capsule_by_id_or_key(&sdb, id_or_key) {
        AnchorLookupResult::FoundEligible { record, .. }
        | AnchorLookupResult::Ineligible {
            record: Some(record),
            ..
        } => record,
        AnchorLookupResult::ConfirmedAbsent => {
            return Err(AnchorError::NotFound(id_or_key.to_string()))
        }
        AnchorLookupResult::Ambiguous { reason, .. } => return Err(AnchorError::Ambiguous(reason)),
        AnchorLookupResult::UnavailableOrUnreadable { reason } => {
            return Err(AnchorError::Unavailable(reason))
        }
        AnchorLookupResult::Ineligible { reason, .. } => return Err(AnchorError::NotFound(reason)),
    };

    let target_scope = AnchorScopeV2::session_private(
        platform,
        &snap.repo_root,
        &snap.state_key,
        Some(&snap.branch),
        &clean_sid,
        clean_task.as_deref(),
        clean_role.as_deref(),
    )
    .expect("clean non-empty session_id");

    let target_scope_key = target_scope.scope_hash();
    let provenance_origin = format!(
        "{}:{}:{}",
        source.checkpoint_id_or_key(),
        source.platform,
        source.session_id.as_deref().unwrap_or("unbound")
    );
    let mut claimed = StoredCapsuleRecord {
        scope_key: target_scope_key.clone(),
        platform: target_scope.platform,
        repo_root: target_scope.repo_root.clone(),
        worktree_id: target_scope.worktree_id.clone(),
        branch: target_scope.branch.clone(),
        task_id: target_scope.task_id.clone(),
        session_id: target_scope.session_id.clone(),
        role: target_scope.role.clone(),
        handoff: false,
        needs_reinject: true,
        revision: 1,
        source_kind: "claimed_handoff".to_string(),
        capsule: source.capsule.clone(),
        rendered_markdown: String::new(),
        git_snapshot: source.git_snapshot.clone(),
        jev_audit: source.jev_audit.clone(),
        injected_sessions: Vec::new(),
        saved_at: now_unix_secs(),
        checkpoint_id: String::new(),
        scope_kind: AnchorScopeKind::SessionPrivate,
        save_nonce: String::new(),
        target_platform: None,
        target_session_id: None,
        claimed_from: Some(provenance_origin),
        render_version: CURRENT_RENDER_VERSION,
    };
    claimed.rendered_markdown = claimed.render_safe_markdown();
    save_capsule_atomic(&mut sdb, &mut claimed, &target_scope, true)?;

    // If source was an explicit TargetedHandoff for this exact receiver, consume it so it doesn't double-inject.
    if source.scope_kind == AnchorScopeKind::TargetedHandoff
        && source.target_platform == Some(platform)
        && source.target_session_id.as_deref() == Some(clean_sid.as_str())
    {
        let _ = commit_capsule_emitted_cas(
            &mut sdb,
            &source.scope_key,
            source.revision,
            &source.save_nonce,
            &clean_sid,
        );
    }

    Ok(claimed)
}

pub fn clear_capsule_and_shadow(
    storage: &StorageManager,
    snap: &GitSnapshot,
    platform: Platform,
    task_id: Option<&str>,
    session_id: Option<&str>,
    role: Option<&str>,
) -> Result<(bool, Option<StoredCapsuleRecord>), AnchorError> {
    let scope = make_scope(platform, snap, task_id, session_id, role);
    let scope_key = scope.scope_hash();
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)?;
    let prev = load_capsule_by_scope_checked(&sdb, &scope_key, Some(&scope))
        .map_err(|e| AnchorError::Unavailable(e.to_string()))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use jev_core::git::git_snapshot;
    use jev_storage::StoragePaths;
    use serde_json::json;
    use std::process::Command;
    use tempfile::TempDir;

    fn make_storage(tmp: &TempDir) -> StorageManager {
        let cfg = tmp.path().join("cfg");
        let data = tmp.path().join("data");
        let cache = tmp.path().join("cache");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&cache).unwrap();
        StorageManager::from_paths(StoragePaths {
            config_dir: cfg,
            data_dir: data.clone(),
            cache_dir: cache.clone(),
            state_db_file: data.join("state.sqlite"),
            cache_db_file: cache.join("cache.sqlite"),
            backups_dir: data.join("backups"),
            migrations_dir: data.join("migrations"),
            graphs_dir: cache.join("graphs"),
        })
    }

    fn init_repo(dir: &Path) -> GitSnapshot {
        std::fs::create_dir_all(dir).unwrap();
        Command::new("git")
            .args(["-C", &dir.to_string_lossy(), "init", "-b", "main"])
            .output()
            .unwrap();
        Command::new("git")
            .args(["-C", &dir.to_string_lossy(), "config", "user.email", "t@e.com"])
            .output()
            .unwrap();
        Command::new("git")
            .args(["-C", &dir.to_string_lossy(), "config", "user.name", "T"])
            .output()
            .unwrap();
        std::fs::write(dir.join("lib.rs"), "pub fn run() {}\n").unwrap();
        Command::new("git")
            .args(["-C", &dir.to_string_lossy(), "add", "."])
            .output()
            .unwrap();
        Command::new("git")
            .args(["-C", &dir.to_string_lossy(), "commit", "-m", "init"])
            .output()
            .unwrap();
        git_snapshot(dir, true)
    }

    #[test]
    fn case7_collision_safe_save_preserves_existing_record_on_identity_mismatch() {
        let tmp = TempDir::new().unwrap();
        let storage = make_storage(&tmp);
        let repo = tmp.path().join("repo");
        let snap = init_repo(&repo);

        let rec = persist_validated_capsule(
            &storage,
            &repo,
            &snap,
            &json!({
                "goal": "Original session capsule goal",
                "pinned_locations": ["lib.rs:L1"],
                "next_steps": ["Keep safe"]
            }),
            Platform::Claude,
            Some("T1"),
            Some("sess-1"),
            Some("worker"),
            false,
            true,
            false,
            "manual_quick",
            None,
        )
        .unwrap();

        let mut sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let mismatched_scope = AnchorScopeV2::session_private(
            Platform::Codex,
            &snap.repo_root,
            &snap.state_key,
            Some(&snap.branch),
            "sess-1",
            Some("T1"),
            Some("worker"),
        )
        .unwrap();
        let mut forging_rec = rec.clone();
        forging_rec.platform = Platform::Codex;
        forging_rec.capsule.goal = "Overwritten capsule goal!".to_string();

        let err = save_capsule_atomic(&mut sdb, &mut forging_rec, &mismatched_scope, false)
            .unwrap_err();
        assert!(matches!(err, AnchorError::ScopeCollision(_)));

        let stored = load_capsule_by_scope_checked(&sdb, &rec.scope_key, Some(&rec.scope()))
            .unwrap()
            .unwrap();
        assert_eq!(stored.capsule.goal, "Original session capsule goal");
        assert_eq!(stored.platform, Platform::Claude);
        assert_eq!(stored.revision, 1);
    }

    #[test]
    fn cas_commit_and_claim_preserve_concurrent_newer_save() {
        let tmp = TempDir::new().unwrap();
        let storage = make_storage(&tmp);
        let repo = tmp.path().join("repo");
        let snap = init_repo(&repo);

        let rev1 = persist_validated_capsule(
            &storage,
            &repo,
            &snap,
            &json!({
                "goal": "Revision 1 goal",
                "pinned_locations": ["lib.rs:L1"],
                "next_steps": ["Step 1"]
            }),
            Platform::Claude,
            None,
            Some("sess-a"),
            None,
            false,
            true,
            false,
            "manual_quick",
            None,
        )
        .unwrap();
        let mut sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        assert!(mark_capsule_needs_reinject(&sdb, &rev1.scope_key, rev1.revision, &rev1.save_nonce).unwrap());

        let rev2 = persist_validated_capsule(
            &storage,
            &repo,
            &snap,
            &json!({
                "goal": "Revision 2 concurrent save goal",
                "pinned_locations": ["lib.rs:L1"],
                "next_steps": ["Step 2"]
            }),
            Platform::Claude,
            None,
            Some("sess-a"),
            None,
            false,
            true,
            false,
            "manual_quick",
            None,
        )
        .unwrap();
        assert_eq!(rev2.revision, 2);
        assert_ne!(rev2.save_nonce, rev1.save_nonce);

        assert!(mark_capsule_needs_reinject(&sdb, &rev2.scope_key, rev2.revision, &rev2.save_nonce).unwrap());
        let stale_ok = commit_capsule_emitted_cas(
            &mut sdb,
            &rev1.scope_key,
            rev1.revision,
            &rev1.save_nonce,
            "sess-a",
        )
        .unwrap();
        assert!(!stale_ok, "late commit for rev1 must not mutate rev2");

        let still_rev2 = load_capsule_by_scope_checked(&sdb, &rev2.scope_key, None)
            .unwrap()
            .unwrap();
        assert!(still_rev2.needs_reinject);
        assert!(still_rev2.injected_sessions.is_empty());

        // Claim into sess-b
        drop(sdb);
        let claimed = claim_capsule_into_scope(
            &storage,
            rev2.checkpoint_id_or_key(),
            &snap,
            Platform::Codex,
            "sess-b",
            None,
            None,
        )
        .unwrap();
        assert_eq!(claimed.platform, Platform::Codex);
        assert_eq!(claimed.session_id.as_deref(), Some("sess-b"));
        assert!(claimed.needs_reinject);
        assert!(claimed.claimed_from.is_some());
    }
}
