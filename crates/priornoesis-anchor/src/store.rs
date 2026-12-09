use crate::capsule::{
    audit_capsule, render_capsule_markdown_with_knowledge, validate_and_render_capsule,
    verify_pins_with_resolver, AnchorCapsule, AuditFieldKnowledge, AuditResult, RenderProvenance,
    SnapshotFieldKnowledge, CURRENT_RENDER_VERSION,
};
use crate::meter::AdaptiveMeterState;
use crate::shadow::ShadowState;
use crate::transcript::{
    anchor_meter_to_observation, observe_live_transcript, TranscriptParserKind,
};
use crate::{AnchorError, AUTO_EXPIRE_SECONDS};
use priornoesis_core::git::{git_snapshot, GitSnapshot, SubRepoSnapshot};
use priornoesis_core::{
    clean_scope_token, framed_blake3_hex, now_unix_secs, AnchorScopeKind, AnchorScopeV2,
    HostSessionKey, Platform,
};
use priornoesis_judgment::DecisionBackend;
use priornoesis_storage::{CacheDb, LockWaitBudget, StateDb, StorageManager};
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
    #[serde(default)]
    pub reinject_epoch: i64,
    #[serde(default)]
    pub snapshot_knowledge: SnapshotFieldKnowledge,
    #[serde(default)]
    pub audit_knowledge: AuditFieldKnowledge,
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
        if self.scope_kind == AnchorScopeKind::LegacyUnresolved {
            return RenderProvenance {
                checkpoint_id: Some(self.checkpoint_id_or_key().to_string()),
                scope_kind: Some(AnchorScopeKind::LegacyUnresolved),
                legacy_unresolved: true,
                ..Default::default()
            };
        }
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
            legacy_unresolved: false,
        }
    }

    /// Always render from validated structured capsule data (`self.capsule`) rather than
    /// replaying legacy `rendered_markdown`, preventing historical banner bypass (`D1`).
    pub fn render_safe_markdown(&self) -> String {
        render_capsule_markdown_with_knowledge(
            &self.capsule,
            &self.git_snapshot,
            self.snapshot_knowledge,
            Some(&self.render_provenance()),
        )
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
        compare_dirty_known: bool,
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
        compare_dirty_known: bool,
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

#[derive(Debug, Clone)]
pub struct CallerBoundary {
    pub platform: Platform,
    pub repo_root: String,
    pub worktree_id: String,
    pub branch: Option<String>,
    pub session_id: Option<String>,
    pub task_id: Option<String>,
    pub role: Option<String>,
    pub identity_conflict: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ClaimOptions {
    pub expected_source_revision: Option<i64>,
    pub expected_source_save_nonce: Option<String>,
    pub replace_existing: bool,
    pub expected_dest_revision: Option<i64>,
    pub expected_dest_save_nonce: Option<String>,
}

/// Validates the canonical 32-lowercase-hex format emitted by `generate_unique_token`.
pub fn is_valid_save_nonce(nonce: &str) -> bool {
    let trimmed = nonce.trim();
    trimmed.len() == 32 && trimmed.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl ClaimOptions {
    /// Construct generation-bound claim options matching a specific targeted handoff receipt.
    pub fn for_source_generation(revision: i64, save_nonce: impl Into<String>) -> Self {
        Self {
            expected_source_revision: Some(revision),
            expected_source_save_nonce: Some(save_nonce.into()),
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimOutcome {
    Created,
    Replaced,
    AlreadyClaimedSameGeneration,
}

#[derive(Debug, Clone)]
pub struct ClaimResult {
    pub record: StoredCapsuleRecord,
    pub outcome: ClaimOutcome,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnreadableCapsuleEntry {
    pub checkpoint_id: String,
    pub scope_key: String,
    pub scope_kind: AnchorScopeKind,
    pub repo_root: String,
    pub saved_at: f64,
    pub reason: String,
}

#[derive(Debug, Clone, Default)]
pub struct CapsuleListResult {
    pub records: Vec<StoredCapsuleRecord>,
    pub unreadable: Vec<UnreadableCapsuleEntry>,
}

struct RawCapsuleRow {
    scope_key: String,
    platform_s: String,
    repo_root: String,
    worktree_id: String,
    branch: Option<String>,
    task_id: Option<String>,
    session_id: Option<String>,
    role: Option<String>,
    handoff: bool,
    needs_reinject: bool,
    revision: i64,
    source_kind: String,
    capsule_json: String,
    rendered_markdown: String,
    git_snapshot_json: String,
    jev_audit_json: String,
    injected_sessions_json: String,
    saved_at: f64,
    checkpoint_id: String,
    scope_kind_s: String,
    save_nonce: String,
    target_platform_s: Option<String>,
    target_session_id: Option<String>,
    claimed_from: Option<String>,
    render_version: i64,
    reinject_epoch: i64,
}

impl RawCapsuleRow {
    fn checkpoint_id_or_key(&self) -> &str {
        if self.checkpoint_id.trim().is_empty() {
            &self.scope_key
        } else {
            &self.checkpoint_id
        }
    }
}

pub fn decode_git_snapshot_compat(
    raw_json: &str,
    scope_kind: AnchorScopeKind,
    fallback_repo_root: &str,
    fallback_state_key: &str,
    scope_key: &str,
) -> Result<(GitSnapshot, SnapshotFieldKnowledge), AnchorLoadError> {
    if scope_kind != AnchorScopeKind::LegacyUnresolved {
        let snap: GitSnapshot = serde_json::from_str(raw_json).map_err(|e| {
            AnchorLoadError::Decode(format!("invalid git_snapshot_json for '{scope_key}': {e}"))
        })?;
        return Ok((snap, SnapshotFieldKnowledge::default()));
    }

    let val: Value = serde_json::from_str(raw_json).map_err(|e| {
        AnchorLoadError::Decode(format!("invalid git_snapshot_json for '{scope_key}': {e}"))
    })?;
    let obj = val.as_object().ok_or_else(|| {
        AnchorLoadError::Decode(format!(
            "invalid git_snapshot_json for '{scope_key}': expected JSON object"
        ))
    })?;

    let opt_str = |key: &str| -> Result<Option<String>, AnchorLoadError> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(other) => Err(AnchorLoadError::Decode(format!(
                "invalid git_snapshot_json.{key} for '{scope_key}': expected string, got {other}"
            ))),
        }
    };

    let (repo_root, repo_root_known) = match opt_str("repo_root")? {
        Some(r) if !r.trim().is_empty() => (r, true),
        Some(_) | None => (fallback_repo_root.to_string(), false),
    };
    let (state_key, state_key_known) = match opt_str("state_key")? {
        Some(sk) if !sk.trim().is_empty() => (sk, true),
        Some(_) | None => (
            if !fallback_state_key.is_empty() {
                fallback_state_key.to_string()
            } else {
                scope_key.to_string()
            },
            false,
        ),
    };
    let (branch, branch_known) = match opt_str("branch")? {
        Some(b) if !b.trim().is_empty() => (b, true),
        _ => (String::new(), false),
    };
    let (head_sha, head_sha_known) = match opt_str("head_sha")? {
        Some(h) => (h, true),
        None => (String::new(), false),
    };
    let (head_full_sha, head_full_sha_known) = match opt_str("head_full_sha")? {
        Some(h) if !h.trim().is_empty() => (h, true),
        Some(_) | None => (String::new(), false),
    };
    let (dirty_count, dirty_count_known) = match obj.get("dirty_count") {
        None | Some(Value::Null) => (0usize, false),
        Some(v) => match v.as_u64() {
            Some(n) => match usize::try_from(n) {
                Ok(u) => (u, true),
                Err(_) => {
                    return Err(AnchorLoadError::Decode(format!(
                        "invalid git_snapshot_json.dirty_count for '{scope_key}': out of range"
                    )))
                }
            },
            None => {
                return Err(AnchorLoadError::Decode(format!(
                    "invalid git_snapshot_json.dirty_count for '{scope_key}': expected non-negative integer"
                )))
            }
        },
    };
    let (is_direct_git, is_direct_git_known) = match obj.get("is_direct_git") {
        None | Some(Value::Null) => (false, false),
        Some(Value::Bool(b)) => (*b, true),
        Some(other) => {
            return Err(AnchorLoadError::Decode(format!(
                "invalid git_snapshot_json.is_direct_git for '{scope_key}': expected bool, got {other}"
            )))
        }
    };
    let (sub_repos, sub_repos_known): (Vec<SubRepoSnapshot>, bool) = match obj.get("sub_repos") {
        None | Some(Value::Null) => (Vec::new(), false),
        Some(Value::Array(_)) => {
            let parsed = serde_json::from_value::<Vec<SubRepoSnapshot>>(obj["sub_repos"].clone())
                .map_err(|e| {
                    AnchorLoadError::Decode(format!(
                        "invalid git_snapshot_json.sub_repos for '{scope_key}': {e}"
                    ))
                })?;
            (parsed, true)
        }
        Some(other) => {
            return Err(AnchorLoadError::Decode(format!(
                "invalid git_snapshot_json.sub_repos for '{scope_key}': expected array, got {other}"
            )))
        }
    };

    Ok((
        GitSnapshot {
            repo_root,
            state_key,
            branch,
            head_sha,
            head_full_sha,
            dirty_count,
            sub_repos,
            is_direct_git,
        },
        SnapshotFieldKnowledge {
            repo_root_known,
            state_key_known,
            branch_known,
            head_sha_known,
            head_full_sha_known,
            dirty_count_known,
            is_direct_git_known,
            sub_repos_known,
        },
    ))
}

/// Separate compatibility decoder for `jev_audit_json` so missing historical fields remain
/// explicitly unknown without manufacturing `ok: true` or failing legacy rows, while keeping strict
/// native decoding isolated (`scope_kind != LegacyUnresolved`).
pub fn decode_audit_compat(
    raw_json: &str,
    scope_kind: AnchorScopeKind,
    scope_key: &str,
) -> Result<(AuditResult, AuditFieldKnowledge), AnchorLoadError> {
    let trimmed = raw_json.trim();
    if scope_kind != AnchorScopeKind::LegacyUnresolved {
        if trimmed.is_empty() || trimmed == "{}" {
            return Ok((
                AuditResult::unknown_placeholder(),
                AuditFieldKnowledge::all_unknown(),
            ));
        }
        let parsed: AuditResult = serde_json::from_str(trimmed).map_err(|e| {
            AnchorLoadError::Decode(format!("invalid jev_audit_json for '{scope_key}': {e}"))
        })?;
        return Ok((parsed, AuditFieldKnowledge::default()));
    }

    if trimmed.is_empty() {
        return Ok((
            AuditResult::unknown_placeholder(),
            AuditFieldKnowledge::all_unknown(),
        ));
    }
    let val: Value = serde_json::from_str(trimmed).map_err(|e| {
        AnchorLoadError::Decode(format!("invalid jev_audit_json for '{scope_key}': {e}"))
    })?;
    let obj = val.as_object().ok_or_else(|| {
        AnchorLoadError::Decode(format!(
            "invalid jev_audit_json for '{scope_key}': expected JSON object"
        ))
    })?;

    let (status, status_known) = match obj.get("status") {
        None | Some(Value::Null) => ("unknown".to_string(), false),
        Some(Value::String(s)) if !s.trim().is_empty() => (s.clone(), true),
        Some(Value::String(_)) => ("unknown".to_string(), false),
        Some(other) => {
            return Err(AnchorLoadError::Decode(format!(
                "invalid jev_audit_json.status for '{scope_key}': expected string, got {other}"
            )))
        }
    };
    let (ok, ok_known) = match obj.get("ok") {
        None | Some(Value::Null) => (false, false),
        Some(Value::Bool(b)) => (*b, true),
        Some(other) => {
            return Err(AnchorLoadError::Decode(format!(
                "invalid jev_audit_json.ok for '{scope_key}': expected bool, got {other}"
            )))
        }
    };
    let (verified, verified_known) = match obj.get("verified") {
        None | Some(Value::Null) => (false, false),
        Some(Value::Bool(b)) => (*b, true),
        Some(other) => {
            return Err(AnchorLoadError::Decode(format!(
                "invalid jev_audit_json.verified for '{scope_key}': expected bool, got {other}"
            )))
        }
    };
    let (failures, failures_known): (Vec<String>, bool) = match obj.get("failures") {
        None | Some(Value::Null) => (Vec::new(), false),
        Some(Value::Array(_)) => {
            let parsed =
                serde_json::from_value::<Vec<String>>(obj["failures"].clone()).map_err(|e| {
                    AnchorLoadError::Decode(format!(
                        "invalid jev_audit_json.failures for '{scope_key}': {e}"
                    ))
                })?;
            (parsed, true)
        }
        Some(other) => {
            return Err(AnchorLoadError::Decode(format!(
                "invalid jev_audit_json.failures for '{scope_key}': expected array, got {other}"
            )))
        }
    };
    let (scores, scores_known): (std::collections::BTreeMap<String, Option<f64>>, bool) =
        match obj.get("scores") {
            None | Some(Value::Null) => (Default::default(), false),
            Some(Value::Object(_)) => {
                let parsed = serde_json::from_value::<
                    std::collections::BTreeMap<String, Option<f64>>,
                >(obj["scores"].clone())
                .map_err(|e| {
                    AnchorLoadError::Decode(format!(
                        "invalid jev_audit_json.scores for '{scope_key}': {e}"
                    ))
                })?;
                (parsed, true)
            }
            Some(other) => {
                return Err(AnchorLoadError::Decode(format!(
                    "invalid jev_audit_json.scores for '{scope_key}': expected object, got {other}"
                )))
            }
        };
    let (cost_usd, cost_usd_known) = match obj.get("cost_usd") {
        None | Some(Value::Null) => (0.0, false),
        Some(v) => match v.as_f64().filter(|c| c.is_finite()) {
            Some(c) => (c, true),
            None => {
                return Err(AnchorLoadError::Decode(format!(
                    "invalid jev_audit_json.cost_usd for '{scope_key}': expected finite number"
                )))
            }
        },
    };

    Ok((
        AuditResult {
            status,
            ok,
            verified,
            failures,
            scores,
            cost_usd,
        },
        AuditFieldKnowledge {
            status_known,
            ok_known,
            verified_known,
            failures_known,
            scores_known,
            cost_usd_known,
        },
    ))
}

const SELECT_CAPSULE_COLUMNS: &str = "scope_key, platform, repo_root, worktree_id, branch, task_id, session_id, role,
    handoff, needs_reinject, revision, source_kind, capsule_json, rendered_markdown,
    git_snapshot_json, jev_audit_json, injected_sessions, saved_at,
    checkpoint_id, scope_kind, save_nonce, target_platform, target_session_id, claimed_from, render_version, reinject_epoch";

fn read_raw_capsule_row(r: &Row<'_>) -> rusqlite::Result<RawCapsuleRow> {
    Ok(RawCapsuleRow {
        scope_key: r.get(0)?,
        platform_s: r.get(1)?,
        repo_root: r.get(2)?,
        worktree_id: r.get(3)?,
        branch: r.get(4)?,
        task_id: r.get(5)?,
        session_id: r.get(6)?,
        role: r.get(7)?,
        handoff: r.get::<_, i64>(8)? != 0,
        needs_reinject: r.get::<_, i64>(9)? != 0,
        revision: r.get(10)?,
        source_kind: r.get(11)?,
        capsule_json: r.get(12)?,
        rendered_markdown: r.get(13)?,
        git_snapshot_json: r.get(14)?,
        jev_audit_json: r.get(15)?,
        injected_sessions_json: r.get(16)?,
        saved_at: r.get(17)?,
        checkpoint_id: r.get(18)?,
        scope_kind_s: r.get(19)?,
        save_nonce: r.get(20)?,
        target_platform_s: r.get(21)?,
        target_session_id: r.get(22)?,
        claimed_from: r.get(23)?,
        render_version: r.get(24)?,
        reinject_epoch: r.get(25)?,
    })
}

fn decode_raw_capsule_row(raw: RawCapsuleRow) -> Result<StoredCapsuleRecord, AnchorLoadError> {
    let scope_kind = AnchorScopeKind::parse_lossy(&raw.scope_kind_s);
    let capsule: AnchorCapsule = match serde_json::from_str(&raw.capsule_json) {
        Ok(v) => v,
        Err(e) => {
            return Err(AnchorLoadError::Decode(format!(
                "invalid capsule_json for '{}': {e}",
                raw.scope_key
            )))
        }
    };
    if capsule.goal.trim().is_empty() {
        return Err(AnchorLoadError::Decode(format!(
            "empty capsule_json.goal for '{}'",
            raw.scope_key
        )));
    }
    let (git_snapshot, snapshot_knowledge) = decode_git_snapshot_compat(
        &raw.git_snapshot_json,
        scope_kind,
        &raw.repo_root,
        &raw.worktree_id,
        &raw.scope_key,
    )?;
    let (jev_audit, audit_knowledge) =
        decode_audit_compat(&raw.jev_audit_json, scope_kind, &raw.scope_key)?;
    let injected_sessions: Vec<String> = if raw.injected_sessions_json.trim().is_empty() {
        Vec::new()
    } else {
        match serde_json::from_str(&raw.injected_sessions_json) {
            Ok(v) => v,
            Err(e) => {
                return Err(AnchorLoadError::Decode(format!(
                    "invalid injected_sessions for '{}': {e}",
                    raw.scope_key
                )))
            }
        }
    };

    Ok(StoredCapsuleRecord {
        scope_key: raw.scope_key,
        platform: Platform::parse_lossy(&raw.platform_s),
        repo_root: raw.repo_root,
        worktree_id: raw.worktree_id,
        branch: clean_opt_nonempty(raw.branch.as_deref()),
        task_id: clean_scope_token(raw.task_id.as_deref()),
        session_id: clean_scope_token(raw.session_id.as_deref()),
        role: clean_scope_token(raw.role.as_deref()),
        handoff: raw.handoff,
        needs_reinject: raw.needs_reinject,
        revision: raw.revision,
        source_kind: raw.source_kind,
        capsule,
        rendered_markdown: raw.rendered_markdown,
        git_snapshot,
        jev_audit,
        injected_sessions,
        saved_at: raw.saved_at,
        checkpoint_id: raw.checkpoint_id,
        scope_kind,
        save_nonce: raw.save_nonce,
        target_platform: raw
            .target_platform_s
            .as_deref()
            .and_then(|s| (!s.trim().is_empty()).then(|| Platform::parse_lossy(s))),
        target_session_id: clean_scope_token(raw.target_session_id.as_deref()),
        claimed_from: clean_opt_nonempty(raw.claimed_from.as_deref()),
        render_version: raw.render_version,
        reinject_epoch: raw.reinject_epoch,
        snapshot_knowledge,
        audit_knowledge,
    })
}

fn decode_capsule_row(r: &Row<'_>) -> rusqlite::Result<Result<StoredCapsuleRecord, AnchorLoadError>> {
    let raw = read_raw_capsule_row(r)?;
    Ok(decode_raw_capsule_row(raw))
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

fn is_cli_unbound_legacy_recovery(caller: &CallerBoundary) -> bool {
    caller.platform == Platform::Cli
        && clean_scope_token(caller.session_id.as_deref()).is_none()
        && clean_scope_token(caller.task_id.as_deref()).is_none()
        && clean_scope_token(caller.role.as_deref()).is_none()
        && !caller.identity_conflict
}

struct BoundaryFields<'a> {
    checkpoint_or_key: &'a str,
    scope_kind: AnchorScopeKind,
    platform: Platform,
    repo_root: &'a str,
    worktree_id: &'a str,
    branch: Option<&'a str>,
    session_id: Option<&'a str>,
    task_id: Option<&'a str>,
    role: Option<&'a str>,
    handoff: bool,
    target_platform: Option<Platform>,
    target_session_id: Option<&'a str>,
}

fn authorize_boundary_fields(
    fields: &BoundaryFields<'_>,
    caller: &CallerBoundary,
    require_same_repo: bool,
    require_same_worktree: bool,
    include_legacy: bool,
) -> Result<(), AnchorError> {
    if caller.identity_conflict {
        return Err(AnchorError::Ambiguous(
            "conflicting session identifiers in caller context".to_string(),
        ));
    }
    let clean_caller_sid = clean_scope_token(caller.session_id.as_deref());
    let clean_caller_task = clean_scope_token(caller.task_id.as_deref());
    let clean_caller_role = clean_scope_token(caller.role.as_deref());

    if fields.scope_kind == AnchorScopeKind::LegacyUnresolved {
        if !include_legacy {
            return Err(AnchorError::Unauthorized(format!(
                "legacy_unresolved checkpoint '{}' requires explicit --include-legacy recovery",
                fields.checkpoint_or_key
            )));
        }
        if !is_cli_unbound_legacy_recovery(caller) {
            return Err(AnchorError::LegacyRecoveryRestricted(
                "legacy recovery (--include-legacy) requires an unbound standalone CLI caller without host/session/task/role context".to_string(),
            ));
        }
        if require_same_repo
            && (caller.repo_root.is_empty() || fields.repo_root != caller.repo_root)
        {
            return Err(AnchorError::Unauthorized(format!(
                "checkpoint '{}' belongs to repository '{}', not '{}'",
                fields.checkpoint_or_key, fields.repo_root, caller.repo_root
            )));
        }
        return Ok(());
    }

    if require_same_repo && fields.repo_root != caller.repo_root {
        return Err(AnchorError::Unauthorized(format!(
            "checkpoint '{}' belongs to another repository boundary",
            fields.checkpoint_or_key
        )));
    }
    if require_same_worktree
        && (fields.worktree_id != caller.worktree_id
            || clean_opt_nonempty(fields.branch) != clean_opt_nonempty(caller.branch.as_deref()))
    {
        return Err(AnchorError::Unauthorized(format!(
            "checkpoint '{}' belongs to another worktree/branch boundary",
            fields.checkpoint_or_key
        )));
    }

    let rec_sid = clean_scope_token(fields.session_id);
    let rec_task = clean_scope_token(fields.task_id);
    let rec_role = clean_scope_token(fields.role);

    match fields.scope_kind {
        AnchorScopeKind::SessionPrivate => {
            if fields.platform == caller.platform
                && clean_caller_sid.is_some()
                && rec_sid == clean_caller_sid
                && rec_task == clean_caller_task
                && rec_role == clean_caller_role
            {
                Ok(())
            } else {
                Err(AnchorError::Unauthorized(format!(
                    "checkpoint '{}' is private to a different session/platform/task/role scope",
                    fields.checkpoint_or_key
                )))
            }
        }
        AnchorScopeKind::TargetedHandoff => {
            let rec_t_sid = clean_scope_token(fields.target_session_id);
            let is_recipient = fields.handoff
                && fields.target_platform == Some(caller.platform)
                && clean_caller_sid.is_some()
                && rec_t_sid == clean_caller_sid
                && rec_task == clean_caller_task
                && rec_role == clean_caller_role;
            let is_sender = fields.platform == caller.platform
                && rec_task == clean_caller_task
                && rec_role == clean_caller_role
                && match (&rec_sid, &clean_caller_sid) {
                    (Some(rs), Some(cs)) => rs == cs,
                    (None, None) => true,
                    _ => false,
                };
            if is_recipient || is_sender {
                Ok(())
            } else {
                Err(AnchorError::Unauthorized(format!(
                    "targeted handoff checkpoint '{}' is restricted to its sender or designated recipient",
                    fields.checkpoint_or_key
                )))
            }
        }
        AnchorScopeKind::ManualUnbound => {
            if clean_caller_sid.is_none()
                && fields.platform == caller.platform
                && rec_task == clean_caller_task
                && rec_role == clean_caller_role
            {
                Ok(())
            } else {
                Err(AnchorError::Unauthorized(format!(
                    "manual_unbound checkpoint '{}' is not accessible from this caller boundary",
                    fields.checkpoint_or_key
                )))
            }
        }
        AnchorScopeKind::LegacyUnresolved => unreachable!(),
    }
}

pub fn authorize_record_read(
    rec: &StoredCapsuleRecord,
    caller: &CallerBoundary,
    require_same_repo: bool,
    require_same_worktree: bool,
    include_legacy: bool,
) -> Result<(), AnchorError> {
    authorize_boundary_fields(
        &BoundaryFields {
            checkpoint_or_key: rec.checkpoint_id_or_key(),
            scope_kind: rec.scope_kind,
            platform: rec.platform,
            repo_root: &rec.repo_root,
            worktree_id: &rec.worktree_id,
            branch: rec.branch.as_deref(),
            session_id: rec.session_id.as_deref(),
            task_id: rec.task_id.as_deref(),
            role: rec.role.as_deref(),
            handoff: rec.handoff,
            target_platform: rec.target_platform,
            target_session_id: rec.target_session_id.as_deref(),
        },
        caller,
        require_same_repo,
        require_same_worktree,
        include_legacy,
    )
}

fn authorize_raw_boundary(
    raw: &RawCapsuleRow,
    caller: &CallerBoundary,
    require_same_repo: bool,
    require_same_worktree: bool,
    include_legacy: bool,
) -> Result<(), AnchorError> {
    let target_platform = raw
        .target_platform_s
        .as_deref()
        .and_then(|s| (!s.trim().is_empty()).then(|| Platform::parse_lossy(s)));
    authorize_boundary_fields(
        &BoundaryFields {
            checkpoint_or_key: raw.checkpoint_id_or_key(),
            scope_kind: AnchorScopeKind::parse_lossy(&raw.scope_kind_s),
            platform: Platform::parse_lossy(&raw.platform_s),
            repo_root: &raw.repo_root,
            worktree_id: &raw.worktree_id,
            branch: raw.branch.as_deref(),
            session_id: raw.session_id.as_deref(),
            task_id: raw.task_id.as_deref(),
            role: raw.role.as_deref(),
            handoff: raw.handoff,
            target_platform,
            target_session_id: raw.target_session_id.as_deref(),
        },
        caller,
        require_same_repo,
        require_same_worktree,
        include_legacy,
    )
}

fn fetch_raw_records_by_id_or_key(
    conn: &rusqlite::Connection,
    trimmed: &str,
) -> Result<Vec<RawCapsuleRow>, AnchorLoadError> {
    let sql = format!(
        "SELECT {SELECT_CAPSULE_COLUMNS} FROM anchor_capsules WHERE checkpoint_id = ?1 OR scope_key = ?1 ORDER BY saved_at DESC"
    );
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| AnchorLoadError::Sqlite(e.to_string()))?;
    let rows = stmt
        .query_map(params![trimmed], read_raw_capsule_row)
        .map_err(|e| AnchorLoadError::Sqlite(e.to_string()))?;
    let mut raw_recs = Vec::new();
    for item in rows {
        match item {
            Ok(raw) => raw_recs.push(raw),
            Err(e) => return Err(AnchorLoadError::Sqlite(e.to_string())),
        }
    }
    Ok(raw_recs)
}

fn fetch_records_by_id_or_key(
    conn: &rusqlite::Connection,
    trimmed: &str,
) -> Result<Vec<StoredCapsuleRecord>, AnchorLoadError> {
    let raw_recs = fetch_raw_records_by_id_or_key(conn, trimmed)?;
    let mut recs = Vec::with_capacity(raw_recs.len());
    for raw in raw_recs {
        recs.push(decode_raw_capsule_row(raw)?);
    }
    Ok(recs)
}

fn lookup_result_for_single_record(rec: StoredCapsuleRecord) -> AnchorLookupResult {
    let dirty_known = !rec.repo_root.is_empty() && Path::new(&rec.repo_root).is_dir();
    let cmp_snap = if dirty_known {
        git_snapshot(Path::new(&rec.repo_root), true)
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
            compare_dirty_known: dirty_known,
        };
    }
    if !rec.is_fresh_at(now) {
        return AnchorLookupResult::Ineligible {
            reason: "expired_manual_capsule".to_string(),
            expired_record: Some(rec.clone()),
            record: Some(rec),
            compare_snap: cmp_snap,
            compare_dirty_known: dirty_known,
        };
    }
    AnchorLookupResult::FoundEligible {
        record: rec,
        compare_snap: cmp_snap,
        compare_dirty_known: dirty_known,
    }
}

pub fn load_capsule_by_id_or_key(state_db: &StateDb, id_or_key: &str) -> AnchorLookupResult {
    let trimmed = id_or_key.trim();
    if trimmed.is_empty() {
        return AnchorLookupResult::ConfirmedAbsent;
    }
    let mut recs = match fetch_records_by_id_or_key(state_db.conn(), trimmed) {
        Ok(r) => r,
        Err(e) => {
            return AnchorLookupResult::UnavailableOrUnreadable {
                reason: e.to_string(),
            }
        }
    };
    if recs.is_empty() {
        return AnchorLookupResult::ConfirmedAbsent;
    }
    if recs.len() > 1 {
        return AnchorLookupResult::Ambiguous {
            ambiguous_repos: recs.iter().map(|r| r.repo_root.clone()).collect(),
            reason: format!("multiple checkpoints matched '{trimmed}'"),
        };
    }
    lookup_result_for_single_record(recs.remove(0))
}

pub fn load_capsule_by_id_authorized(
    state_db: &StateDb,
    id_or_key: &str,
    caller: &CallerBoundary,
    include_legacy: bool,
) -> Result<AnchorLookupResult, AnchorError> {
    if caller.identity_conflict {
        return Ok(AnchorLookupResult::Ambiguous {
            ambiguous_repos: Vec::new(),
            reason: "conflicting session identifiers in caller context".to_string(),
        });
    }
    if include_legacy && !is_cli_unbound_legacy_recovery(caller) {
        return Err(AnchorError::LegacyRecoveryRestricted(
            "legacy recovery (--include-legacy) requires an unbound standalone CLI caller without host/session/task/role context".to_string(),
        ));
    }
    let trimmed = id_or_key.trim();
    if trimmed.is_empty() {
        return Ok(AnchorLookupResult::ConfirmedAbsent);
    }
    let mut raw_recs = match fetch_raw_records_by_id_or_key(state_db.conn(), trimmed) {
        Ok(r) => r,
        Err(e) => {
            return Ok(AnchorLookupResult::UnavailableOrUnreadable {
                reason: e.to_string(),
            })
        }
    };
    if raw_recs.is_empty() {
        return Ok(AnchorLookupResult::ConfirmedAbsent);
    }
    if raw_recs.len() > 1 {
        let auth_count = raw_recs
            .iter()
            .filter(|r| authorize_raw_boundary(r, caller, true, true, include_legacy).is_ok())
            .count();
        if auth_count == 0 {
            return Err(AnchorError::Unauthorized(format!(
                "checkpoint '{trimmed}' is not accessible from this caller boundary"
            )));
        }
        return Ok(AnchorLookupResult::Ambiguous {
            ambiguous_repos: Vec::new(),
            reason: format!("multiple checkpoints matched '{trimmed}'"),
        });
    }
    let raw = raw_recs.remove(0);
    authorize_raw_boundary(&raw, caller, true, true, include_legacy)?;
    let rec = match decode_raw_capsule_row(raw) {
        Ok(r) => r,
        Err(e) => {
            return Ok(AnchorLookupResult::UnavailableOrUnreadable {
                reason: e.to_string(),
            })
        }
    };
    Ok(lookup_result_for_single_record(rec))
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

pub fn list_capsules_authorized_with_diagnostics(
    state_db: &StateDb,
    caller: &CallerBoundary,
    all_repos: bool,
    include_legacy: bool,
) -> Result<CapsuleListResult, AnchorError> {
    if caller.identity_conflict {
        return Err(AnchorError::Ambiguous(
            "conflicting session identifiers in caller context".to_string(),
        ));
    }
    if include_legacy && !is_cli_unbound_legacy_recovery(caller) {
        return Err(AnchorError::LegacyRecoveryRestricted(
            "legacy recovery (--include-legacy) requires an unbound standalone CLI caller without host/session/task/role context".to_string(),
        ));
    }
    // `--all` is a selection option, never a cross-repo/cross-worktree/cross-branch authorization grant.
    // Enforce identical full boundary ACLs BEFORE JSON decode so unauthorized corrupted rows neither leak nor block valid rows.
    let repo_filter = (!all_repos && !caller.repo_root.is_empty()).then_some(caller.repo_root.as_str());
    let sql = match repo_filter {
        Some(_) => format!(
            "SELECT {SELECT_CAPSULE_COLUMNS} FROM anchor_capsules WHERE repo_root = ?1 ORDER BY saved_at DESC"
        ),
        None => format!("SELECT {SELECT_CAPSULE_COLUMNS} FROM anchor_capsules ORDER BY saved_at DESC"),
    };
    let mut stmt = state_db.conn().prepare(&sql)?;
    let rows = match repo_filter {
        Some(rr) => stmt.query_map(params![rr], read_raw_capsule_row)?,
        None => stmt.query_map([], read_raw_capsule_row)?,
    };
    let mut result = CapsuleListResult::default();
    for item in rows {
        let raw = item?;
        if authorize_raw_boundary(&raw, caller, true, true, include_legacy).is_err() {
            continue;
        }
        let cid = raw.checkpoint_id_or_key().to_string();
        let sk = raw.scope_key.clone();
        let skind = AnchorScopeKind::parse_lossy(&raw.scope_kind_s);
        let rr = raw.repo_root.clone();
        let saved_at = raw.saved_at;
        match decode_raw_capsule_row(raw) {
            Ok(rec) => result.records.push(rec),
            Err(e) => result.unreadable.push(UnreadableCapsuleEntry {
                checkpoint_id: cid,
                scope_key: sk,
                scope_kind: skind,
                repo_root: rr,
                saved_at,
                reason: e.to_string(),
            }),
        }
    }
    Ok(result)
}

pub fn list_capsules_authorized(
    state_db: &StateDb,
    caller: &CallerBoundary,
    all_repos: bool,
    include_legacy: bool,
) -> Result<Vec<StoredCapsuleRecord>, AnchorError> {
    list_capsules_authorized_with_diagnostics(state_db, caller, all_repos, include_legacy)
        .map(|res| res.records)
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
        rec.reinject_epoch = 0;
        rec.injected_sessions.clear();
    }

    tx.execute(
        "INSERT INTO anchor_capsules
         (scope_key, platform, repo_root, worktree_id, branch, task_id, session_id, role,
          handoff, needs_reinject, revision, source_kind, capsule_json, rendered_markdown,
          git_snapshot_json, jev_audit_json, injected_sessions, saved_at,
          checkpoint_id, scope_kind, save_nonce, target_platform, target_session_id,
          claimed_from, render_version, reinject_epoch)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26)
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
           render_version = excluded.render_version,
           reinject_epoch = excluded.reinject_epoch",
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
            rec.reinject_epoch,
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
          claimed_from, render_version, reinject_epoch)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26)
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
           render_version = excluded.render_version,
           reinject_epoch = excluded.reinject_epoch",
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
            rec.reinject_epoch,
        ],
    )?;
    Ok(())
}

/// CAS helper: mark `needs_reinject = 1` and record monotonic `reinject_epoch` on exact `(scope_key, revision, save_nonce)`.
pub fn mark_capsule_needs_reinject(
    state_db: &StateDb,
    scope_key: &str,
    expected_revision: i64,
    expected_save_nonce: &str,
    reinject_epoch: i64,
) -> Result<bool, AnchorError> {
    let changed = state_db.conn().execute(
        "UPDATE anchor_capsules
         SET needs_reinject = 1, reinject_epoch = MAX(reinject_epoch, ?4)
         WHERE scope_key = ?1 AND revision = ?2 AND save_nonce = ?3",
        params![scope_key, expected_revision, expected_save_nonce, reinject_epoch],
    )?;
    Ok(changed > 0)
}

/// Post-emit CAS helper (`C4`/`D5`): clear `needs_reinject` and record `recipient_session_id`
/// ONLY if `(scope_key, revision, save_nonce, reinject_epoch)` matches AND receiver is authorized.
pub fn commit_capsule_emitted_cas(
    state_db: &mut StateDb,
    scope_key: &str,
    expected_revision: i64,
    expected_save_nonce: &str,
    expected_reinject_epoch: i64,
    recipient_platform: Platform,
    recipient_session_id: &str,
) -> Result<bool, AnchorError> {
    let Some(clean_sid) = clean_scope_token(Some(recipient_session_id)) else {
        return Ok(false);
    };
    let tx = state_db
        .conn_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    type CasRow = (
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        i64,
        String,
    );
    let existing: Option<CasRow> = match tx.query_row(
        "SELECT scope_kind, platform, session_id, target_platform, target_session_id, reinject_epoch, injected_sessions
         FROM anchor_capsules
         WHERE scope_key = ?1 AND revision = ?2 AND save_nonce = ?3",
        params![scope_key, expected_revision, expected_save_nonce],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        },
    ) {
        Ok(row) => Some(row),
        Err(rusqlite::Error::QueryReturnedNoRows) => None,
        Err(e) => return Err(AnchorError::Sqlite(e)),
    };
    let Some((sk_s, plat_s, sid_opt, tplat_opt, tsid_opt, live_re_ep, inj_raw)) = existing else {
        return Ok(false);
    };
    if live_re_ep != expected_reinject_epoch {
        return Ok(false);
    }
    let sk = AnchorScopeKind::parse_lossy(&sk_s);
    let rec_plat = Platform::parse_lossy(&plat_s);
    let rec_tplat = tplat_opt
        .as_deref()
        .and_then(|s| (!s.trim().is_empty()).then(|| Platform::parse_lossy(s)));
    let recipient_ok = match sk {
        AnchorScopeKind::SessionPrivate => {
            rec_plat == recipient_platform
                && clean_scope_token(sid_opt.as_deref()).as_deref() == Some(clean_sid.as_str())
        }
        AnchorScopeKind::TargetedHandoff => {
            rec_tplat == Some(recipient_platform)
                && clean_scope_token(tsid_opt.as_deref()).as_deref() == Some(clean_sid.as_str())
        }
        AnchorScopeKind::ManualUnbound | AnchorScopeKind::LegacyUnresolved => false,
    };
    if !recipient_ok {
        return Ok(false);
    }

    let mut injected: Vec<String> = serde_json::from_str(&inj_raw).unwrap_or_default();
    if !injected.contains(&clean_sid) {
        injected.push(clean_sid);
        if injected.len() > 8 {
            let d = injected.len() - 8;
            injected.drain(..d);
        }
    }
    let inj_json = serde_json::to_string(&injected)?;
    let changed = tx.execute(
        "UPDATE anchor_capsules SET needs_reinject = 0, injected_sessions = ?1
         WHERE scope_key = ?2 AND revision = ?3 AND save_nonce = ?4 AND reinject_epoch = ?5",
        params![
            inj_json,
            scope_key,
            expected_revision,
            expected_save_nonce,
            expected_reinject_epoch
        ],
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

pub fn update_meter_atomic<F, R>(
    cache_db: &mut CacheDb,
    platform: Platform,
    session_id: &str,
    f: F,
) -> Result<(R, AdaptiveMeterState), AnchorError>
where
    F: FnOnce(&mut AdaptiveMeterState) -> R,
{
    let hkey = HostSessionKey::new(platform, session_id).storage_key();
    let tx = cache_db
        .conn_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    let row: Option<(i64, i64, f64, String)> = match tx.query_row(
        "SELECT compact_epoch, lifecycle_tracked, last_compact_ts, meter_json
         FROM anchor_meters WHERE host_session_key = ?1",
        params![&hkey],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    ) {
        Ok(v) => Some(v),
        Err(rusqlite::Error::QueryReturnedNoRows) => None,
        Err(e) => return Err(AnchorError::Sqlite(e)),
    };
    let mut meter = match row {
        Some((ep, lt, lct, mj)) => {
            let mut m: AdaptiveMeterState = serde_json::from_str(&mj).unwrap_or_default();
            m.compact_epoch = ep;
            m.lifecycle_tracked = lt != 0;
            m.last_compact_epoch_ts = lct;
            m
        }
        None => AdaptiveMeterState::default(),
    };
    let out = f(&mut meter);
    let mj = serde_json::to_string(&meter)?;
    tx.execute(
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
    tx.commit()?;
    Ok((out, meter))
}

pub fn load_shadow_state(cache_db: &CacheDb, scope_key: &str) -> ShadowState {
    let row: Option<(String, i64, i64, i64)> = cache_db
        .conn()
        .query_row(
            "SELECT shadow_json, needs_reinject, shadow_gen, reinject_epoch FROM anchor_shadow_state WHERE scope_key = ?1",
            params![scope_key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .ok();
    match row {
        Some((sj, nr, sg, re)) => {
            let mut st: ShadowState = serde_json::from_str(&sj).unwrap_or_default();
            st.shadow_needs_reinject = nr != 0;
            st.shadow_gen = sg;
            st.reinject_epoch = re;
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
    let init_gen = shadow.shadow_gen.max(1);
    cache_db.conn().execute(
        "INSERT INTO anchor_shadow_state
         (scope_key, git_state_key, shadow_json, needs_reinject, updated_at, shadow_gen, reinject_epoch)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(scope_key) DO UPDATE SET
           git_state_key = excluded.git_state_key,
           shadow_json = excluded.shadow_json,
           needs_reinject = excluded.needs_reinject,
           updated_at = excluded.updated_at,
           shadow_gen = anchor_shadow_state.shadow_gen + 1,
           reinject_epoch = excluded.reinject_epoch",
        params![
            scope_key,
            &shadow.git_state_key,
            sj,
            if shadow.shadow_needs_reinject { 1 } else { 0 },
            now_unix_secs(),
            init_gen,
            shadow.reinject_epoch,
        ],
    )?;
    Ok(())
}

/// Atomically mutate shadow observations inside `BEGIN IMMEDIATE`, advancing `shadow_gen`
/// without overwriting concurrent `needs_reinject`/`reinject_epoch` unless task completed.
pub fn update_shadow_observations_atomic<F, R>(
    cache_db: &mut CacheDb,
    scope_key: &str,
    f: F,
) -> Result<(R, ShadowState), AnchorError>
where
    F: FnOnce(&mut ShadowState) -> R,
{
    let tx = cache_db
        .conn_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    let row: Option<(String, i64, i64, i64)> = match tx.query_row(
        "SELECT shadow_json, needs_reinject, shadow_gen, reinject_epoch
         FROM anchor_shadow_state WHERE scope_key = ?1",
        params![scope_key],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    ) {
        Ok(v) => Some(v),
        Err(rusqlite::Error::QueryReturnedNoRows) => None,
        Err(e) => return Err(AnchorError::Sqlite(e)),
    };
    let mut sh = match row {
        Some((sj, nr, sg, re)) => {
            let mut st: ShadowState = serde_json::from_str(&sj).unwrap_or_default();
            st.shadow_needs_reinject = nr != 0;
            st.shadow_gen = sg;
            st.reinject_epoch = re;
            st
        }
        None => ShadowState::default(),
    };
    let out = f(&mut sh);
    sh.shadow_gen = sh.shadow_gen.saturating_add(1).max(1);
    let sj = serde_json::to_string(&sh)?;
    tx.execute(
        "INSERT INTO anchor_shadow_state
         (scope_key, git_state_key, shadow_json, needs_reinject, updated_at, shadow_gen, reinject_epoch)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(scope_key) DO UPDATE SET
           git_state_key = excluded.git_state_key,
           shadow_json = excluded.shadow_json,
           needs_reinject = excluded.needs_reinject,
           updated_at = excluded.updated_at,
           shadow_gen = anchor_shadow_state.shadow_gen + 1,
           reinject_epoch = excluded.reinject_epoch",
        params![
            scope_key,
            &sh.git_state_key,
            sj,
            if sh.shadow_needs_reinject { 1 } else { 0 },
            now_unix_secs(),
            sh.shadow_gen,
            sh.reinject_epoch,
        ],
    )?;
    tx.commit()?;
    Ok((out, sh))
}

/// Atomically latch `needs_reinject = 1` and bump `shadow_gen` + `reinject_epoch` without rewriting `shadow_json` (`C4`).
pub fn mark_shadow_needs_reinject_atomic(
    cache_db: &mut CacheDb,
    scope_key: &str,
    compact_epoch: i64,
) -> Result<Option<(i64, i64)>, AnchorError> {
    let tx = cache_db
        .conn_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    let changed = tx.execute(
        "UPDATE anchor_shadow_state
         SET needs_reinject = 1,
             reinject_epoch = MAX(reinject_epoch, ?2),
             shadow_gen = shadow_gen + 1,
             updated_at = ?3
         WHERE scope_key = ?1",
        params![scope_key, compact_epoch, now_unix_secs()],
    )?;
    if changed == 0 {
        return Ok(None);
    }
    let res: (i64, i64) = tx.query_row(
        "SELECT shadow_gen, reinject_epoch FROM anchor_shadow_state WHERE scope_key = ?1",
        params![scope_key],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    tx.commit()?;
    Ok(Some(res))
}

/// Post-emit generation-safe conditional update on `anchor_shadow_state` (`C4`):
/// never reads old `shadow_json` and writes it back over concurrent `PostToolUse` updates,
/// and aborts if `shadow_gen`, `reinject_epoch`, or live `anchor_meters.compact_epoch` advanced.
pub fn commit_shadow_emitted_cas(
    cache_db: &mut CacheDb,
    scope_key: &str,
    expected_shadow_gen: i64,
    expected_reinject_epoch: i64,
    expected_compact_epoch: i64,
    platform: Platform,
    session_id: &str,
) -> Result<bool, AnchorError> {
    let hkey = HostSessionKey::new(platform, session_id).storage_key();
    let tx = cache_db
        .conn_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    let live_epoch: Option<i64> = match tx.query_row(
        "SELECT compact_epoch FROM anchor_meters WHERE host_session_key = ?1",
        params![&hkey],
        |r| r.get(0),
    ) {
        Ok(ep) => Some(ep),
        Err(rusqlite::Error::QueryReturnedNoRows) => None,
        Err(e) => return Err(AnchorError::Sqlite(e)),
    };
    if let Some(ep) = live_epoch {
        if ep != expected_compact_epoch {
            return Ok(false);
        }
    }
    let changed = tx.execute(
        "UPDATE anchor_shadow_state
         SET needs_reinject = 0,
             shadow_gen = shadow_gen + 1,
             updated_at = ?4
         WHERE scope_key = ?1
           AND needs_reinject = 1
           AND shadow_gen = ?2
           AND reinject_epoch = ?3",
        params![
            scope_key,
            expected_shadow_gen,
            expected_reinject_epoch,
            now_unix_secs()
        ],
    )?;
    tx.commit()?;
    Ok(changed > 0)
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
    let resolver = priornoesis_symbol::LegacyV1Resolver::new();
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
    resolver: &dyn priornoesis_symbol::AnchorResolver,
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
    resolver: &dyn priornoesis_symbol::AnchorResolver,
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
        reinject_epoch: 0,
        snapshot_knowledge: SnapshotFieldKnowledge::default(),
        audit_knowledge: AuditFieldKnowledge::default(),
    };
    save_capsule_atomic(&mut sdb, &mut rec, &scope, false)?;

    // Reset meter epoch counters & clear shadow reinject ONLY for clean same-session private saves.
    if !is_targeted {
        if let Some(ref sid) = clean_session {
            if let Ok(mut cdb) = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL) {
                let _ = update_meter_atomic(&mut cdb, platform, sid, |meter| {
                    let existing_tp = meter.transcript_path.clone();
                    let obs = observe_live_transcript(
                        platform,
                        existing_tp.as_deref(),
                        Some(sid.as_str()),
                    );
                    meter.reset_epoch_counters();
                    meter.last_seen_head_sha = snap.head_sha.clone();
                    if obs.parser != TranscriptParserKind::Unavailable {
                        anchor_meter_to_observation(meter, &obs);
                    } else {
                        meter.baseline_transcript_bytes = 0;
                        meter.baseline_initialized = false;
                        meter.last_seen_transcript_bytes = 0;
                        meter.epoch_start_offset = 0;
                        if existing_tp
                            .as_deref()
                            .is_some_and(|p| !Path::new(p).is_file())
                        {
                            meter.transcript_path = None;
                            meter.transcript_ino = 0;
                        }
                    }
                });

                let _ = update_shadow_observations_atomic(&mut cdb, &scope_key, |shadow| {
                    shadow.shadow_needs_reinject = false;
                });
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
        if !rec.handoff
            || clean_opt_nonempty(rec.branch.as_deref()) != expected_branch
            || clean_scope_token(rec.task_id.as_deref()) != expected_task
            || clean_scope_token(rec.role.as_deref()) != expected_role
        {
            continue;
        }
        if for_hook_restore {
            if rec.injected_sessions.iter().any(|s| s == target_session_id) {
                continue;
            }
            if let Some(dest_scope) = AnchorScopeV2::session_private(
                target_platform,
                &snap.repo_root,
                &snap.state_key,
                expected_branch.as_deref(),
                target_session_id,
                expected_task.as_deref(),
                expected_role.as_deref(),
            ) {
                let dest_key = dest_scope.scope_hash();
                let already_claimed: i64 = state_db
                    .conn()
                    .query_row(
                        "SELECT COUNT(*) FROM anchor_handoff_claims
                         WHERE source_scope_key = ?1
                           AND source_revision = ?2
                           AND source_save_nonce = ?3
                           AND target_scope_key = ?4",
                        params![&rec.scope_key, rec.revision, &rec.save_nonce, &dest_key],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                if already_claimed > 0 {
                    continue;
                }
            }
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
            reason: "conflicting or ambiguous session identity".to_string(),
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
                compare_dirty_known: false,
            };
        };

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
                        compare_dirty_known: false,
                    };
                }
                if rec.is_fresh_at(now) {
                    return AnchorLookupResult::FoundEligible {
                        record: rec,
                        compare_snap: snap.clone(),
                        compare_dirty_known: false,
                    };
                }
                // C6/D3: Do not broaden lookup to Step 2/3 once exact-scope primary candidate is Ineligible.
                return AnchorLookupResult::Ineligible {
                    reason: "expired_manual_capsule".to_string(),
                    expired_record: Some(rec.clone()),
                    record: Some(rec),
                    compare_snap: snap.clone(),
                    compare_dirty_known: false,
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

        let mut expired_manual: Option<(StoredCapsuleRecord, GitSnapshot)> = None;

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
                        compare_dirty_known: false,
                    };
                }
                if let Some(exp) = cands.into_iter().next() {
                    return AnchorLookupResult::Ineligible {
                        reason: "expired_manual_capsule".to_string(),
                        expired_record: Some(exp.clone()),
                        record: Some(exp),
                        compare_snap: snap.clone(),
                        compare_dirty_known: false,
                    };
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
                    compare_dirty_known: false,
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
                        compare_dirty_known: false,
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
                compare_dirty_known: false,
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
                    compare_dirty_known: true,
                };
            }
            return AnchorLookupResult::Ineligible {
                reason: "expired_manual_capsule".to_string(),
                expired_record: Some(rec.clone()),
                record: Some(rec),
                compare_snap: snap.clone(),
                compare_dirty_known: true,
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
                        compare_dirty_known: true,
                    };
                }
                return AnchorLookupResult::Ineligible {
                    reason: "expired_manual_capsule".to_string(),
                    expired_record: Some(rec.clone()),
                    record: Some(rec),
                    compare_snap: snap.clone(),
                    compare_dirty_known: true,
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
                    git_snapshot(Path::new(&rec.repo_root), true)
                } else {
                    best_snap
                };
            if rec.is_fresh_at(now) {
                return AnchorLookupResult::FoundEligible {
                    record: rec,
                    compare_snap: cmp_snap,
                    compare_dirty_known: true,
                };
            }
            return AnchorLookupResult::Ineligible {
                reason: "expired_manual_capsule".to_string(),
                expired_record: Some(rec.clone()),
                record: Some(rec),
                compare_snap: cmp_snap,
                compare_dirty_known: true,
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
            ..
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

/// Authorized, atomic, destination-preserving claim (`C1` + `C2`):
/// only an explicit, fresh, boundary-matching `TargetedHandoff` targeting `(platform, session_id)`
/// may be claimed into the receiving session's `SessionPrivate` scope inside one `BEGIN IMMEDIATE` tx.
#[allow(clippy::too_many_arguments)]
pub fn claim_capsule_into_scope_v2(
    storage: &StorageManager,
    id_or_key: &str,
    snap: &GitSnapshot,
    platform: Platform,
    session_id: &str,
    task_id: Option<&str>,
    role: Option<&str>,
    opts: &ClaimOptions,
) -> Result<ClaimResult, AnchorError> {
    let clean_sid = clean_scope_token(Some(session_id)).ok_or_else(|| {
        AnchorError::InvalidSchema(
            "anchor claim requires a valid non-empty, non-default session_id (--session or host session env)."
                .to_string(),
        )
    })?;
    let trimmed_id = id_or_key.trim();
    if trimmed_id.is_empty() {
        return Err(AnchorError::NotFound(id_or_key.to_string()));
    }
    // Q1: Require exact, well-formed source generation binding BEFORE any store lookup,
    // disclosure, destination inspection/mutation, or claim bookkeeping.
    let exp_rev = opts
        .expected_source_revision
        .filter(|rev| *rev >= 1)
        .ok_or_else(|| {
            AnchorError::GenerationMismatch(
                "anchor claim requires exact positive --source-revision and 32-hex --source-nonce"
                    .to_string(),
            )
        })?;
    let exp_nonce = opts
        .expected_source_save_nonce
        .as_deref()
        .map(str::trim)
        .filter(|n| is_valid_save_nonce(n))
        .map(str::to_string)
        .ok_or_else(|| {
            AnchorError::GenerationMismatch(
                "anchor claim requires exact positive --source-revision and 32-hex --source-nonce"
                    .to_string(),
            )
        })?;
    let clean_task = clean_scope_token(task_id);
    let clean_role = clean_scope_token(role);
    let mut sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)?;
    let tx = sdb
        .conn_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)?;

    let mut source_recs = fetch_records_by_id_or_key(&tx, trimmed_id)
        .map_err(|e| AnchorError::Unavailable(e.to_string()))?;
    if source_recs.is_empty() {
        return Err(AnchorError::NotFound(trimmed_id.to_string()));
    }
    if source_recs.len() > 1 {
        return Err(AnchorError::Ambiguous(format!(
            "multiple checkpoints matched '{trimmed_id}'"
        )));
    }
    let source = source_recs.remove(0);

    // C1: Source-side handoff permission & receiver boundary eligibility BEFORE destination read/mutation.
    if source.scope_kind != AnchorScopeKind::TargetedHandoff || !source.handoff {
        return Err(AnchorError::Unauthorized(format!(
            "checkpoint '{}' (scope={}) is not an authorized targeted handoff",
            source.checkpoint_id_or_key(),
            source.scope_kind.as_str()
        )));
    }
    if source.target_platform != Some(platform)
        || clean_scope_token(source.target_session_id.as_deref()).as_deref()
            != Some(clean_sid.as_str())
    {
        return Err(AnchorError::Unauthorized(format!(
            "checkpoint '{}' targets {}:{}, not {}:{}",
            source.checkpoint_id_or_key(),
            source
                .target_platform
                .map(|p| p.as_str())
                .unwrap_or("none"),
            source.target_session_id.as_deref().unwrap_or("none"),
            platform,
            clean_sid
        )));
    }
    if source.repo_root != snap.repo_root
        || source.worktree_id != snap.state_key
        || clean_opt_nonempty(source.branch.as_deref()) != clean_opt_nonempty(Some(&snap.branch))
        || clean_scope_token(source.task_id.as_deref()) != clean_task
        || clean_scope_token(source.role.as_deref()) != clean_role
    {
        return Err(AnchorError::Unauthorized(format!(
            "receiving boundary does not match source repository/worktree/branch/task/role for checkpoint '{}'",
            source.checkpoint_id_or_key()
        )));
    }
    let now = now_unix_secs();
    if !source.is_fresh_at(now) {
        return Err(AnchorError::Unauthorized(format!(
            "targeted handoff checkpoint '{}' has expired",
            source.checkpoint_id_or_key()
        )));
    }
    // Q1: Validate exact source revision and save_nonce inside the atomic transaction
    // without echoing stored values on mismatch, before touching destination or claims ledger.
    if source.revision != exp_rev || source.save_nonce != exp_nonce {
        return Err(AnchorError::GenerationMismatch(format!(
            "source generation binding mismatch for '{}': provided revision/nonce does not match current handoff generation",
            source.checkpoint_id_or_key()
        )));
    }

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
        "id={}|scope={}|origin={}:{}|rev={}|nonce={}",
        source.checkpoint_id_or_key(),
        source.scope_key,
        source.platform,
        source.session_id.as_deref().unwrap_or("unbound"),
        source.revision,
        source.save_nonce
    );

    let already_claimed_gen: i64 = tx.query_row(
        "SELECT COUNT(*) FROM anchor_handoff_claims
         WHERE source_scope_key = ?1 AND source_revision = ?2 AND source_save_nonce = ?3 AND target_scope_key = ?4",
        params![
            &source.scope_key,
            source.revision,
            &source.save_nonce,
            &target_scope_key
        ],
        |r| r.get(0),
    )?;

    let sql_dest =
        format!("SELECT {SELECT_CAPSULE_COLUMNS} FROM anchor_capsules WHERE scope_key = ?1");
    let existing_dest = tx.query_row(&sql_dest, params![&target_scope_key], decode_capsule_row);
    let (mut claimed, outcome) = match existing_dest {
        Ok(Ok(old)) => {
            if let Err(msg) = verify_identity_columns_match(&old, &target_scope) {
                return Err(AnchorError::ScopeCollision(msg));
            }
            if old.source_kind == "claimed_handoff"
                && old.claimed_from.as_deref() == Some(provenance_origin.as_str())
                && already_claimed_gen > 0
            {
                tx.commit()?;
                return Ok(ClaimResult {
                    record: old,
                    outcome: ClaimOutcome::AlreadyClaimedSameGeneration,
                });
            }
            if !opts.replace_existing {
                return Err(AnchorError::DestinationExists(format!(
                    "destination scope already has checkpoint '{}' (r{}); pass --replace to overwrite explicitly",
                    old.checkpoint_id_or_key(),
                    old.revision
                )));
            }
            if let Some(ed_rev) = opts.expected_dest_revision {
                if old.revision != ed_rev {
                    return Err(AnchorError::GenerationMismatch(format!(
                        "destination revision mismatch: actual r{}, expected r{}",
                        old.revision, ed_rev
                    )));
                }
            }
            if let Some(ref ed_nonce) = opts.expected_dest_save_nonce {
                let trim_n = ed_nonce.trim();
                if !trim_n.is_empty() && old.save_nonce != trim_n {
                    return Err(AnchorError::GenerationMismatch(
                        "destination save_nonce mismatch".to_string(),
                    ));
                }
            }
            let chk_id = if old.checkpoint_id.trim().is_empty() {
                format!("chk_{}", &generate_unique_token(b"CHK", &target_scope_key)[..16])
            } else {
                old.checkpoint_id
            };
            let rec = StoredCapsuleRecord {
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
                revision: old.revision + 1,
                source_kind: "claimed_handoff".to_string(),
                capsule: source.capsule.clone(),
                rendered_markdown: String::new(),
                git_snapshot: source.git_snapshot.clone(),
                jev_audit: source.jev_audit.clone(),
                injected_sessions: Vec::new(),
                saved_at: source.saved_at,
                checkpoint_id: chk_id,
                scope_kind: AnchorScopeKind::SessionPrivate,
                save_nonce: generate_unique_token(b"NONCE", &target_scope_key)[..32].to_string(),
                target_platform: None,
                target_session_id: None,
                claimed_from: Some(provenance_origin.clone()),
                render_version: CURRENT_RENDER_VERSION,
                reinject_epoch: 0,
                snapshot_knowledge: source.snapshot_knowledge,
                audit_knowledge: source.audit_knowledge,
            };
            (rec, ClaimOutcome::Replaced)
        }
        Ok(Err(e)) => {
            return Err(AnchorError::ScopeCollision(format!(
                "existing destination at scope_key '{}' cannot be verified: {e}",
                target_scope_key
            )));
        }
        Err(rusqlite::Error::QueryReturnedNoRows) => {
            let chk_id = format!("chk_{}", &generate_unique_token(b"CHK", &target_scope_key)[..16]);
            let rec = StoredCapsuleRecord {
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
                saved_at: source.saved_at,
                checkpoint_id: chk_id,
                scope_kind: AnchorScopeKind::SessionPrivate,
                save_nonce: generate_unique_token(b"NONCE", &target_scope_key)[..32].to_string(),
                target_platform: None,
                target_session_id: None,
                claimed_from: Some(provenance_origin.clone()),
                render_version: CURRENT_RENDER_VERSION,
                reinject_epoch: 0,
                snapshot_knowledge: source.snapshot_knowledge,
                audit_knowledge: source.audit_knowledge,
            };
            (rec, ClaimOutcome::Created)
        }
        Err(e) => return Err(AnchorError::Sqlite(e)),
    };

    claimed.rendered_markdown = claimed.render_safe_markdown();
    tx.execute(
        "INSERT INTO anchor_capsules
         (scope_key, platform, repo_root, worktree_id, branch, task_id, session_id, role,
          handoff, needs_reinject, revision, source_kind, capsule_json, rendered_markdown,
          git_snapshot_json, jev_audit_json, injected_sessions, saved_at,
          checkpoint_id, scope_kind, save_nonce, target_platform, target_session_id,
          claimed_from, render_version, reinject_epoch)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26)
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
           render_version = excluded.render_version,
           reinject_epoch = excluded.reinject_epoch",
        params![
            &claimed.scope_key,
            claimed.platform.as_str(),
            &claimed.repo_root,
            &claimed.worktree_id,
            &claimed.branch,
            &claimed.task_id,
            &claimed.session_id,
            &claimed.role,
            0i64,
            1i64,
            claimed.revision,
            &claimed.source_kind,
            serde_json::to_string(&claimed.capsule)?,
            &claimed.rendered_markdown,
            serde_json::to_string(&claimed.git_snapshot)?,
            serde_json::to_string(&claimed.jev_audit)?,
            serde_json::to_string(&claimed.injected_sessions)?,
            claimed.saved_at,
            &claimed.checkpoint_id,
            claimed.scope_kind.as_str(),
            &claimed.save_nonce,
            Option::<String>::None,
            Option::<String>::None,
            &claimed.claimed_from,
            claimed.render_version,
            claimed.reinject_epoch,
        ],
    )?;

    // Record claim bookkeeping atomically WITHOUT mutating source.injected_sessions (claiming != host delivery).
    tx.execute(
        "INSERT OR IGNORE INTO anchor_handoff_claims
         (source_scope_key, source_revision, source_save_nonce, target_scope_key, claimed_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            &source.scope_key,
            source.revision,
            &source.save_nonce,
            &target_scope_key,
            now
        ],
    )?;
    tx.commit()?;
    Ok(ClaimResult {
        record: claimed,
        outcome,
    })
}

/// Generation-bound convenience wrapper enforcing mandatory source revision and save_nonce.
#[allow(clippy::too_many_arguments)]
pub fn claim_capsule_into_scope(
    storage: &StorageManager,
    id_or_key: &str,
    snap: &GitSnapshot,
    platform: Platform,
    session_id: &str,
    task_id: Option<&str>,
    role: Option<&str>,
    expected_source_revision: i64,
    expected_source_save_nonce: &str,
) -> Result<StoredCapsuleRecord, AnchorError> {
    claim_capsule_into_scope_v2(
        storage,
        id_or_key,
        snap,
        platform,
        session_id,
        task_id,
        role,
        &ClaimOptions::for_source_generation(expected_source_revision, expected_source_save_nonce),
    )
    .map(|r| r.record)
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
    let mut sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)?;
    let tx = sdb
        .conn_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    let sql_select =
        format!("SELECT {SELECT_CAPSULE_COLUMNS} FROM anchor_capsules WHERE scope_key = ?1");
    let prev = match tx.query_row(&sql_select, params![&scope_key], decode_capsule_row) {
        Ok(Ok(rec)) => {
            verify_identity_columns_match(&rec, &scope).map_err(AnchorError::ScopeCollision)?;
            Some(rec)
        }
        Ok(Err(e)) => return Err(AnchorError::Unavailable(e.to_string())),
        Err(rusqlite::Error::QueryReturnedNoRows) => None,
        Err(e) => return Err(AnchorError::Sqlite(e)),
    };
    let deleted = tx.execute("DELETE FROM anchor_capsules WHERE scope_key = ?1", params![&scope_key])?;
    tx.commit()?;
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
    use priornoesis_core::git::git_snapshot;
    use priornoesis_storage::StoragePaths;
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
        assert!(mark_capsule_needs_reinject(&sdb, &rev1.scope_key, rev1.revision, &rev1.save_nonce, 1).unwrap());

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

        assert!(mark_capsule_needs_reinject(&sdb, &rev2.scope_key, rev2.revision, &rev2.save_nonce, 1).unwrap());
        let stale_ok = commit_capsule_emitted_cas(
            &mut sdb,
            &rev1.scope_key,
            rev1.revision,
            &rev1.save_nonce,
            1,
            Platform::Claude,
            "sess-a",
        )
        .unwrap();
        assert!(!stale_ok, "late commit for rev1 must not mutate rev2");

        // Stale reinject_epoch must also not consume newer epoch
        let stale_ep = commit_capsule_emitted_cas(
            &mut sdb,
            &rev2.scope_key,
            rev2.revision,
            &rev2.save_nonce,
            0,
            Platform::Claude,
            "sess-a",
        )
        .unwrap();
        assert!(!stale_ep, "stale reinject_epoch must not mutate rev2");

        let still_rev2 = load_capsule_by_scope_checked(&sdb, &rev2.scope_key, None)
            .unwrap()
            .unwrap();
        assert!(still_rev2.needs_reinject);
        assert!(still_rev2.injected_sessions.is_empty());

        // C1: Unauthorized claim of SessionPrivate checkpoint (even with checkpoint ID) MUST fail!
        drop(sdb);
        let priv_err = claim_capsule_into_scope(
            &storage,
            rev2.checkpoint_id_or_key(),
            &snap,
            Platform::Codex,
            "sess-b",
            None,
            None,
            rev2.revision,
            &rev2.save_nonce,
        )
        .unwrap_err();
        assert!(matches!(priv_err, AnchorError::Unauthorized(_)));

        // TargetedHandoff claim into Codex `sess-b` succeeds atomically, preserves source, and idempotently repeats
        let targeted = persist_validated_capsule_v2(
            &storage,
            &repo,
            &snap,
            &json!({
                "goal": "Authorized targeted handoff to Codex sess-b",
                "pinned_locations": ["lib.rs:L1"],
                "next_steps": ["Continue in Codex"]
            }),
            Platform::Claude,
            None,
            Some("sess-a"),
            None,
            PersistOptions {
                verify_pins: true,
                force: false,
                handoff: true,
                target_platform: Some(Platform::Codex),
                target_session_id: Some("sess-b".to_string()),
                source_kind: "manual_quick".to_string(),
            },
            None,
            &priornoesis_symbol::LegacyV1Resolver::new(),
        )
        .unwrap();

        let claimed_res = claim_capsule_into_scope_v2(
            &storage,
            targeted.checkpoint_id_or_key(),
            &snap,
            Platform::Codex,
            "sess-b",
            None,
            None,
            &ClaimOptions::for_source_generation(targeted.revision, &targeted.save_nonce),
        )
        .unwrap();
        assert_eq!(claimed_res.outcome, ClaimOutcome::Created);
        assert_eq!(claimed_res.record.platform, Platform::Codex);
        assert_eq!(claimed_res.record.session_id.as_deref(), Some("sess-b"));
        assert!(claimed_res.record.needs_reinject);
        assert!(claimed_res.record.claimed_from.is_some());

        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let src_after = load_capsule_by_scope_checked(&sdb, &targeted.scope_key, None)
            .unwrap()
            .unwrap();
        assert!(src_after.injected_sessions.is_empty(), "claim must not fake delivery on source");

        let repeat = claim_capsule_into_scope_v2(
            &storage,
            targeted.checkpoint_id_or_key(),
            &snap,
            Platform::Codex,
            "sess-b",
            None,
            None,
            &ClaimOptions::for_source_generation(targeted.revision, &targeted.save_nonce),
        )
        .unwrap();
        assert_eq!(repeat.outcome, ClaimOutcome::AlreadyClaimedSameGeneration);
        assert_eq!(repeat.record.revision, 1);
    }

    #[test]
    fn d7_decode_git_snapshot_compat_v1_3_3_empty_and_malformed() {
        let v1_snap = serde_json::json!({
            "repo_root": "/tmp/v1repo",
            "state_key": "repo_1234567890abcdef",
            "branch": "feature/legacy",
            "head_sha": "deadbee",
            "dirty_count": 2,
            "sub_repos": [],
            "is_direct_git": true
        })
        .to_string();
        let (snap, know) = decode_git_snapshot_compat(
            &v1_snap,
            AnchorScopeKind::LegacyUnresolved,
            "/fallback",
            "fallback_sk",
            "anchor_deadbeef",
        )
        .unwrap();
        assert_eq!(snap.branch, "feature/legacy");
        assert_eq!(snap.head_sha, "deadbee");
        assert_eq!(snap.head_full_sha, "");
        assert_eq!(snap.dirty_count, 2);
        assert!(know.branch_known);
        assert!(know.head_sha_known);
        assert!(!know.head_full_sha_known);
        assert!(know.dirty_count_known);

        // Strict non-legacy records still reject missing head_full_sha
        assert!(matches!(
            decode_git_snapshot_compat(
                &v1_snap,
                AnchorScopeKind::SessionPrivate,
                "/fallback",
                "fallback_sk",
                "sk_strict",
            ),
            Err(AnchorLoadError::Decode(_))
        ));

        // Empty legacy JSON preserves unknown flags rather than synthesizing main / dirty=0
        let (empty_snap, empty_know) = decode_git_snapshot_compat(
            "{}",
            AnchorScopeKind::LegacyUnresolved,
            "/fallback",
            "fallback_sk",
            "anchor_empty",
        )
        .unwrap();
        assert_eq!(empty_snap.repo_root, "/fallback");
        assert_eq!(empty_snap.state_key, "fallback_sk");
        assert_eq!(empty_snap.branch, "");
        assert!(!empty_know.repo_root_known);
        assert!(!empty_know.state_key_known);
        assert!(!empty_know.branch_known);
        assert!(!empty_know.head_sha_known);
        assert!(!empty_know.head_full_sha_known);
        assert!(!empty_know.dirty_count_known);
        assert!(!empty_know.is_direct_git_known);
        assert!(!empty_know.sub_repos_known);

        // Wrong field type in legacy JSON rejects loudly instead of silently coalescing
        assert!(matches!(
            decode_git_snapshot_compat(
                r#"{"dirty_count": "not-an-int"}"#,
                AnchorScopeKind::LegacyUnresolved,
                "/fallback",
                "fallback_sk",
                "anchor_bad",
            ),
            Err(AnchorLoadError::Decode(_))
        ));
    }

    #[test]
    fn d7_r2b_decode_git_snapshot_compat_multi_repo_sub_repos_and_malformed() {
        // Grounded in v1.3.3 jev-suite-installer/scripts/anchor.py:259-276 multi-workspace writer
        let v1_multi = serde_json::json!({
            "repo_root": "/tmp/ws_multi",
            "state_key": "/tmp/ws_multi::__multi_workspace__",
            "branch": "workspace[alpha:main, beta:feat/auth]",
            "head_sha": "alpha@a1b2c3d, beta@9f8e7d6",
            "dirty_count": 3,
            "sub_repos": [
                {"name": "alpha", "branch": "main", "head_sha": "a1b2c3d", "dirty_count": 1},
                {"name": "beta", "branch": "feat/auth", "head_sha": "9f8e7d6", "dirty_count": 2}
            ],
            "is_direct_git": false
        })
        .to_string();

        let (snap, know) = decode_git_snapshot_compat(
            &v1_multi,
            AnchorScopeKind::LegacyUnresolved,
            "/fallback",
            "fallback_sk",
            "anchor_multi_01",
        )
        .unwrap();
        assert_eq!(snap.repo_root, "/tmp/ws_multi");
        assert_eq!(snap.state_key, "/tmp/ws_multi::__multi_workspace__");
        assert_eq!(snap.branch, "workspace[alpha:main, beta:feat/auth]");
        assert_eq!(snap.head_sha, "alpha@a1b2c3d, beta@9f8e7d6");
        assert_eq!(snap.head_full_sha, "");
        assert_eq!(snap.dirty_count, 3);
        assert!(!snap.is_direct_git);
        assert_eq!(snap.sub_repos.len(), 2);
        assert_eq!(snap.sub_repos[0].name, "alpha");
        assert_eq!(snap.sub_repos[0].branch, "main");
        assert_eq!(snap.sub_repos[0].head_sha, "a1b2c3d");
        assert_eq!(snap.sub_repos[0].dirty_count, 1);
        assert_eq!(snap.sub_repos[1].name, "beta");
        assert_eq!(snap.sub_repos[1].branch, "feat/auth");
        assert_eq!(snap.sub_repos[1].head_sha, "9f8e7d6");
        assert_eq!(snap.sub_repos[1].dirty_count, 2);

        assert!(know.repo_root_known);
        assert!(know.state_key_known);
        assert!(know.branch_known);
        assert!(know.head_sha_known);
        assert!(!know.head_full_sha_known);
        assert!(know.dirty_count_known);
        assert!(know.is_direct_git_known);
        assert!(know.sub_repos_known);

        // Strict native decoding rejects the v1.3.3 multi-repo fixture missing `head_full_sha`.
        assert!(matches!(
            decode_git_snapshot_compat(
                &v1_multi,
                AnchorScopeKind::SessionPrivate,
                "/fallback",
                "fallback_sk",
                "native_multi",
            ),
            Err(AnchorLoadError::Decode(_))
        ));

        // Malformed sub_repos fails loudly instead of silently returning []
        assert!(matches!(
            decode_git_snapshot_compat(
                r#"{"sub_repos": "not-an-array"}"#,
                AnchorScopeKind::LegacyUnresolved,
                "/fallback",
                "fallback_sk",
                "anchor_bad_sr",
            ),
            Err(AnchorLoadError::Decode(_))
        ));
        assert!(matches!(
            decode_git_snapshot_compat(
                r#"{"sub_repos": [{"name": "alpha", "dirty_count": "bad"}]}"#,
                AnchorScopeKind::LegacyUnresolved,
                "/fallback",
                "fallback_sk",
                "anchor_bad_sr_elem",
            ),
            Err(AnchorLoadError::Decode(_))
        ));
    }

    #[test]
    fn d7_r2c_decode_audit_compat_and_unknown_snapshot_topology() {
        // v1.3.3 partial jev_audit omits failures, scores, cost_usd.
        let v1_audit = r#"{"status": "PASS", "ok": true, "verified": true}"#;
        let (a1, ak1) =
            decode_audit_compat(v1_audit, AnchorScopeKind::LegacyUnresolved, "leg_a1").unwrap();
        assert_eq!(a1.status, "PASS");
        assert!(a1.ok);
        assert!(a1.verified);
        assert!(ak1.status_known);
        assert!(ak1.ok_known);
        assert!(ak1.verified_known);
        assert!(!ak1.failures_known);
        assert!(!ak1.scores_known);
        assert!(!ak1.cost_usd_known);

        // Empty legacy `{}` must NOT fabricate `ok: true`.
        let (a_empty, ak_empty) =
            decode_audit_compat("{}", AnchorScopeKind::LegacyUnresolved, "leg_empty").unwrap();
        assert_eq!(a_empty.status, "unknown");
        assert!(!a_empty.ok);
        assert!(!a_empty.verified);
        assert_eq!(ak_empty, AuditFieldKnowledge::all_unknown());

        // Malformed legacy audit fails decode instead of coercing to defaults.
        assert!(matches!(
            decode_audit_compat(
                r#"{"ok": "yes"}"#,
                AnchorScopeKind::LegacyUnresolved,
                "leg_bad"
            ),
            Err(AnchorLoadError::Decode(_))
        ));
    }

    #[test]
    fn d7_pre_decode_acl_and_unreadable_row_isolation() {
        let tmp = TempDir::new().unwrap();
        let repo1 = tmp.path().join("repo1");
        let repo2 = tmp.path().join("repo2");
        let snap1 = init_repo(&repo1);
        let snap2 = init_repo(&repo2);
        let storage = make_storage(&tmp);

        let valid = persist_validated_capsule_v2(
            &storage,
            &repo1,
            &snap1,
            &serde_json::json!({
                "goal": "Valid repo1 manual checkpoint",
                "pinned_locations": ["lib.rs:L1"],
                "next_steps": ["Continue"]
            }),
            Platform::Cli,
            None,
            None,
            None,
            PersistOptions::default(),
            None,
            &priornoesis_symbol::LegacyV1Resolver::new(),
        )
        .unwrap();

        let mut sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        // Authorized corrupted v3->v4 row in repo1 (empty goal '{}')
        sdb.conn_mut()
            .execute(
                "INSERT INTO anchor_capsules
                 (scope_key, platform, repo_root, worktree_id, branch, handoff, revision, source_kind,
                  capsule_json, rendered_markdown, git_snapshot_json, saved_at, scope_kind, render_version, save_nonce)
                 VALUES ('leg_empty_r1', 'cli', ?1, ?2, ?3, 0, 1, 'migrated_v1', '{}', '', '{}', 100.0, 'legacy_unresolved', 1, '0123456789abcdef0123456789abcdef')",
                params![snap1.repo_root, snap1.state_key, snap1.branch],
            )
            .unwrap();
        // Unauthorized corrupted row in repo2
        sdb.conn_mut()
            .execute(
                "INSERT INTO anchor_capsules
                 (scope_key, platform, repo_root, worktree_id, branch, handoff, revision, source_kind,
                  capsule_json, rendered_markdown, git_snapshot_json, saved_at, scope_kind, render_version, save_nonce)
                 VALUES ('leg_empty_r2', 'cli', ?1, ?2, ?3, 0, 1, 'migrated_v1', '{}', '', '{}', 100.0, 'legacy_unresolved', 1, 'fedcba9876543210fedcba9876543210')",
                params![snap2.repo_root, snap2.state_key, snap2.branch],
            )
            .unwrap();
        drop(sdb);

        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let caller_r1 = CallerBoundary {
            platform: Platform::Cli,
            repo_root: snap1.repo_root.clone(),
            worktree_id: snap1.state_key.clone(),
            branch: Some(snap1.branch.clone()),
            session_id: None,
            task_id: None,
            role: None,
            identity_conflict: false,
        };

        // Without --include-legacy: corrupted LegacyUnresolved in repo1 returns Unauthorized BEFORE decode
        assert!(matches!(
            load_capsule_by_id_authorized(&sdb, "leg_empty_r1", &caller_r1, false),
            Err(AnchorError::Unauthorized(_))
        ));
        // Cross-repo corrupted row returns Unauthorized even WITH --include-legacy
        assert!(matches!(
            load_capsule_by_id_authorized(&sdb, "leg_empty_r2", &caller_r1, true),
            Err(AnchorError::Unauthorized(_))
        ));
        // Authorized empty-goal row in repo1 WITH --include-legacy returns UnavailableOrUnreadable cleanly
        assert!(matches!(
            load_capsule_by_id_authorized(&sdb, "leg_empty_r1", &caller_r1, true),
            Ok(AnchorLookupResult::UnavailableOrUnreadable { .. })
        ));

        // Diagnostic list isolates repo1's unreadable row without blocking valid row or leaking repo2's row
        let list_res = list_capsules_authorized_with_diagnostics(&sdb, &caller_r1, true, true).unwrap();
        assert_eq!(list_res.records.len(), 1);
        assert_eq!(list_res.records[0].scope_key, valid.scope_key);
        assert_eq!(list_res.unreadable.len(), 1);
        assert_eq!(list_res.unreadable[0].scope_key, "leg_empty_r1");
    }
}
