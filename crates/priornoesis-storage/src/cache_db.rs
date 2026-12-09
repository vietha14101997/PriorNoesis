use crate::{LockWaitBudget, StorageError};
use priornoesis_core::now_unix_secs;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;

const MAX_SILENT_COUNTER_BUCKETS: usize = 168;
const MAX_REPOS_PER_BUCKET: usize = 32;

pub const MAX_LOCATE_ARTIFACT_BYTES: usize = 2_097_152;
pub const MAX_LOCATE_ARTIFACT_ROWS: usize = 256;
pub const MAX_LOCATE_CACHE_TOTAL_BYTES: usize = 33_554_432;
pub const LOCATE_ARTIFACT_TTL_SECS: f64 = 86_400.0;

const CACHE_SCHEMA_V1: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version             INTEGER PRIMARY KEY,
    applied_at          REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS anchor_meters (
    host_session_key    TEXT PRIMARY KEY,
    platform            TEXT NOT NULL,
    session_id          TEXT NOT NULL,
    compact_epoch       INTEGER NOT NULL DEFAULT 0,
    lifecycle_tracked   INTEGER NOT NULL DEFAULT 0,
    last_compact_ts     REAL NOT NULL DEFAULT 0.0,
    meter_json          TEXT NOT NULL,
    updated_at          REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS hook_pending_queue (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    host_session_key    TEXT NOT NULL,
    text_hash           TEXT NOT NULL,
    item_json           TEXT NOT NULL,
    boundary_digest     TEXT NOT NULL DEFAULT '',
    item_nonce          TEXT NOT NULL DEFAULT '',
    created_at          REAL NOT NULL,
    expires_at          REAL NOT NULL,
    UNIQUE(host_session_key, text_hash)
);
CREATE INDEX IF NOT EXISTS idx_hook_pending_key ON hook_pending_queue(host_session_key, id);

CREATE TABLE IF NOT EXISTS anchor_shadow_state (
    scope_key           TEXT PRIMARY KEY,
    git_state_key       TEXT NOT NULL,
    shadow_json         TEXT NOT NULL,
    needs_reinject      INTEGER NOT NULL DEFAULT 0,
    updated_at          REAL NOT NULL,
    shadow_gen          INTEGER NOT NULL DEFAULT 1,
    reinject_epoch      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS memory_seen_deliveries (
    delivery_scope_hash TEXT NOT NULL,
    shard_id            TEXT NOT NULL,
    compact_epoch       INTEGER NOT NULL,
    state_sig           TEXT NOT NULL,
    channel             TEXT NOT NULL,
    delivered_at        REAL NOT NULL,
    PRIMARY KEY (delivery_scope_hash, shard_id)
);

CREATE TABLE IF NOT EXISTS hook_dedup (
    sig_hash            TEXT PRIMARY KEY,
    created_at          REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS locate_artifacts (
    result_id             TEXT PRIMARY KEY,
    repo_root             TEXT NOT NULL,
    payload_json          TEXT NOT NULL,
    created_at            REAL NOT NULL,
    expires_at            REAL NOT NULL,
    schema_version        INTEGER NOT NULL DEFAULT 2,
    worktree_root         TEXT NOT NULL DEFAULT '',
    branch                TEXT,
    head_commit           TEXT,
    dirty_files_digest    TEXT NOT NULL DEFAULT '',
    captured_files_digest TEXT NOT NULL DEFAULT '',
    view_generation_id    TEXT NOT NULL DEFAULT '',
    payload_blake3        TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS jev_response_cache (
    cache_key           TEXT PRIMARY KEY,
    provider            TEXT NOT NULL,
    model               TEXT NOT NULL,
    policy_scope        TEXT NOT NULL,
    response_json       TEXT NOT NULL,
    created_at          REAL NOT NULL,
    expires_at          REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS jev_circuit_breaker (
    breaker_key         TEXT PRIMARY KEY,
    tripped_at          REAL NOT NULL,
    http_status         INTEGER,
    message             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS telemetry_events (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    ts                  REAL NOT NULL,
    skill               TEXT NOT NULL,
    action              TEXT NOT NULL,
    ok                  INTEGER NOT NULL,
    platform            TEXT NOT NULL,
    caller              TEXT NOT NULL,
    repo                TEXT,
    meta_json           TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_telemetry_ts ON telemetry_events(ts);

CREATE TABLE IF NOT EXISTS silent_hook_hourly_buckets (
    hour_key            TEXT PRIMARY KEY,
    ts_start            INTEGER NOT NULL,
    total               INTEGER NOT NULL DEFAULT 0,
    by_platform_json    TEXT NOT NULL DEFAULT '{}',
    by_repo_json        TEXT NOT NULL DEFAULT '{}'
);
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySummary {
    pub ok: bool,
    pub since_hours: f64,
    pub repo_filter: Option<String>,
    pub total_events: u64,
    pub by_skill: BTreeMap<String, u64>,
    pub direct_cli_by_skill: BTreeMap<String, u64>,
    pub internal_or_hook_by_skill: BTreeMap<String, u64>,
    pub by_platform: BTreeMap<String, u64>,
    pub by_action: BTreeMap<String, u64>,
    pub by_output_mode: BTreeMap<String, u64>,
    pub tool_output_bytes: u64,
    pub tool_output_tokens_est: u64,
    pub hook_injected_bytes: u64,
    pub hook_injected_tokens_est: u64,
    pub silent_hook_calls: u64,
    pub duplicate_recall_suppressed: u64,
    pub expand_calls: u64,
    pub full_result_requests: u64,
    pub first_event_at: Option<f64>,
    pub last_event_at: Option<f64>,
}

pub struct CacheDb {
    conn: Connection,
    budget_ms: u64,
}

#[cfg(unix)]
fn enforce_owner_private_cache_and_sidecars(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    for suffix in ["", "-wal", "-shm"] {
        let p = if suffix.is_empty() {
            path.to_path_buf()
        } else {
            let mut os = path.as_os_str().to_os_string();
            os.push(suffix);
            PathBuf::from(os)
        };
        if let Ok(md) = std::fs::symlink_metadata(&p) {
            if md.file_type().is_file() && (md.permissions().mode() & 0o077) != 0 {
                let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
            }
        }
    }
}

impl CacheDb {
    pub fn open(path: &Path, budget: LockWaitBudget) -> Result<Self, StorageError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            if let Ok(md) = std::fs::symlink_metadata(path) {
                if md.file_type().is_file() {
                    enforce_owner_private_cache_and_sidecars(path);
                }
            } else {
                let _ = std::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(path);
            }
        }
        let budget_ms = budget.millis();
        let conn = Connection::open(path).map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
        conn.busy_timeout(Duration::from_millis(budget_ms))
            .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;

        let mut db = Self { conn, budget_ms };
        db.migrate()?;
        #[cfg(unix)]
        enforce_owner_private_cache_and_sidecars(path);
        Ok(db)
    }

    fn migrate(&mut self) -> Result<(), StorageError> {
        let user_ver: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        if user_ver >= 4 {
            return Ok(());
        }
        if user_ver == 0 {
            self.conn
                .execute_batch(CACHE_SCHEMA_V1)
                .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        }
        self.ensure_locate_artifacts_v2_columns()?;
        self.ensure_hook_pending_queue_v3_columns()?;
        self.ensure_cache_v4_columns()?;
        let current_ver: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get(0),
            )
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        if current_ver < 4 {
            self.conn
                .execute(
                    "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (4, ?1)",
                    params![now_unix_secs()],
                )
                .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        }
        self.conn
            .execute_batch("PRAGMA user_version = 4;")
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        Ok(())
    }

    fn ensure_cache_v4_columns(&self) -> Result<(), StorageError> {
        let table_cols = |table: &str| -> Result<HashSet<String>, StorageError> {
            let mut stmt = self
                .conn
                .prepare(&format!("PRAGMA table_info({table})"))
                .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
            let cols: HashSet<String> = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?
                .filter_map(Result::ok)
                .collect();
            Ok(cols)
        };

        let hpq_cols = table_cols("hook_pending_queue")?;
        if !hpq_cols.contains("item_nonce") {
            self.conn
                .execute_batch(
                    "ALTER TABLE hook_pending_queue ADD COLUMN item_nonce TEXT NOT NULL DEFAULT ''",
                )
                .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        }

        let sh_cols = table_cols("anchor_shadow_state")?;
        if !sh_cols.contains("shadow_gen") {
            self.conn
                .execute_batch(
                    "ALTER TABLE anchor_shadow_state ADD COLUMN shadow_gen INTEGER NOT NULL DEFAULT 1",
                )
                .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        }
        if !sh_cols.contains("reinject_epoch") {
            self.conn
                .execute_batch(
                    "ALTER TABLE anchor_shadow_state ADD COLUMN reinject_epoch INTEGER NOT NULL DEFAULT 0",
                )
                .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        }
        Ok(())
    }

    fn ensure_hook_pending_queue_v3_columns(&self) -> Result<(), StorageError> {
        let mut stmt = self
            .conn
            .prepare("PRAGMA table_info(hook_pending_queue)")
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        let cols: HashSet<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?
            .filter_map(Result::ok)
            .collect();
        drop(stmt);

        if !cols.contains("boundary_digest") {
            self.conn
                .execute_batch(
                    "ALTER TABLE hook_pending_queue ADD COLUMN boundary_digest TEXT NOT NULL DEFAULT ''",
                )
                .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        }
        Ok(())
    }

    fn ensure_locate_artifacts_v2_columns(&self) -> Result<(), StorageError> {
        let mut stmt = self
            .conn
            .prepare("PRAGMA table_info(locate_artifacts)")
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        let cols: HashSet<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?
            .filter_map(Result::ok)
            .collect();
        drop(stmt);

        let alters = [
            ("schema_version", "ALTER TABLE locate_artifacts ADD COLUMN schema_version INTEGER NOT NULL DEFAULT 2"),
            ("worktree_root", "ALTER TABLE locate_artifacts ADD COLUMN worktree_root TEXT NOT NULL DEFAULT ''"),
            ("branch", "ALTER TABLE locate_artifacts ADD COLUMN branch TEXT"),
            ("head_commit", "ALTER TABLE locate_artifacts ADD COLUMN head_commit TEXT"),
            ("dirty_files_digest", "ALTER TABLE locate_artifacts ADD COLUMN dirty_files_digest TEXT NOT NULL DEFAULT ''"),
            ("captured_files_digest", "ALTER TABLE locate_artifacts ADD COLUMN captured_files_digest TEXT NOT NULL DEFAULT ''"),
            ("view_generation_id", "ALTER TABLE locate_artifacts ADD COLUMN view_generation_id TEXT NOT NULL DEFAULT ''"),
            ("payload_blake3", "ALTER TABLE locate_artifacts ADD COLUMN payload_blake3 TEXT NOT NULL DEFAULT ''"),
        ];
        for (col, ddl) in alters {
            if !cols.contains(col) {
                self.conn
                    .execute_batch(ddl)
                    .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
            }
        }
        Ok(())
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    pub fn budget_ms(&self) -> u64 {
        self.budget_ms
    }

    pub fn set_busy_timeout(&mut self, budget: LockWaitBudget) -> Result<(), StorageError> {
        self.budget_ms = budget.millis();
        self.conn
            .busy_timeout(Duration::from_millis(self.budget_ms))
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))
    }

    pub fn integrity_check(&self) -> Result<bool, StorageError> {
        let res: String = self
            .conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        Ok(res.eq_ignore_ascii_case("ok"))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_telemetry_event(
        &self,
        skill: &str,
        action: &str,
        ok: bool,
        platform: &str,
        caller: &str,
        repo: Option<&str>,
        meta: &Value,
    ) -> Result<(), StorageError> {
        if priornoesis_core::envcompat::var("JEV_DISABLE_TELEMETRY").as_deref() == Ok("1") {
            return Ok(());
        }
        let meta_str = serde_json::to_string(meta)?;
        self.conn
            .execute(
                "INSERT INTO telemetry_events (ts, skill, action, ok, platform, caller, repo, meta_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    now_unix_secs(),
                    skill,
                    action,
                    if ok { 1 } else { 0 },
                    platform,
                    caller,
                    repo,
                    meta_str,
                ],
            )
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        Ok(())
    }

    pub fn record_silent_hook_call(
        &mut self,
        platform: &str,
        repo: Option<&str>,
        ts_override: Option<f64>,
    ) -> Result<(), StorageError> {
        if priornoesis_core::envcompat::var("JEV_DISABLE_TELEMETRY").as_deref() == Ok("1") {
            return Ok(());
        }
        let now = ts_override.unwrap_or_else(now_unix_secs);
        let ts_secs = now.max(0.0) as i64;
        let ts_start = (ts_secs / 3600) * 3600;
        let hour_key = format_utc_hour_key(ts_secs);

        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;

        let existing: Option<(i64, String, String)> = tx
            .query_row(
                "SELECT total, by_platform_json, by_repo_json FROM silent_hook_hourly_buckets WHERE hour_key = ?1",
                params![&hour_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .ok();

        let (mut total, mut by_plat, mut by_repo) = match existing {
            Some((t, bp_s, br_s)) => (
                t,
                serde_json::from_str::<BTreeMap<String, u64>>(&bp_s).unwrap_or_default(),
                serde_json::from_str::<BTreeMap<String, u64>>(&br_s).unwrap_or_default(),
            ),
            None => (0, BTreeMap::new(), BTreeMap::new()),
        };

        total += 1;
        *by_plat.entry(platform.to_string()).or_insert(0) += 1;
        if let Some(r) = repo.filter(|s| !s.is_empty()) {
            if by_repo.contains_key(r) || by_repo.len() < MAX_REPOS_PER_BUCKET {
                *by_repo.entry(r.to_string()).or_insert(0) += 1;
            } else {
                *by_repo.entry("_other".to_string()).or_insert(0) += 1;
            }
        }

        tx.execute(
            "INSERT INTO silent_hook_hourly_buckets (hour_key, ts_start, total, by_platform_json, by_repo_json)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(hour_key) DO UPDATE SET
               ts_start = excluded.ts_start,
               total = excluded.total,
               by_platform_json = excluded.by_platform_json,
               by_repo_json = excluded.by_repo_json",
            params![
                &hour_key,
                ts_start,
                total,
                serde_json::to_string(&by_plat)?,
                serde_json::to_string(&by_repo)?,
            ],
        )
        .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;

        // Trim oldest buckets beyond 168 hours
        tx.execute(
            "DELETE FROM silent_hook_hourly_buckets
             WHERE hour_key NOT IN (
                 SELECT hour_key FROM silent_hook_hourly_buckets
                 ORDER BY ts_start DESC, hour_key DESC
                 LIMIT ?1
             )",
            params![MAX_SILENT_COUNTER_BUCKETS as i64],
        )
        .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;

        tx.commit().map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        Ok(())
    }

    pub fn query_telemetry(
        &self,
        since_hours: f64,
        filter_roots: &[PathBuf],
        repo_filter_str: Option<String>,
    ) -> Result<TelemetrySummary, StorageError> {
        let now = now_unix_secs();
        let cutoff = if since_hours > 0.0 {
            now - since_hours * 3600.0
        } else {
            0.0
        };

        let mut by_skill: BTreeMap<String, u64> = [("jev", 0), ("locate", 0), ("anchor", 0), ("memory", 0)]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        let mut direct_cli_by_skill = by_skill.clone();
        let mut internal_or_hook_by_skill = by_skill.clone();
        let mut by_platform = BTreeMap::new();
        let mut by_action = BTreeMap::new();
        let mut by_output_mode = BTreeMap::new();

        let mut total_events = 0u64;
        let mut tool_output_bytes = 0u64;
        let mut tool_output_tokens_est = 0u64;
        let mut hook_injected_bytes = 0u64;
        let mut hook_injected_tokens_est = 0u64;
        let mut duplicate_recall_suppressed = 0u64;
        let mut expand_calls = 0u64;
        let mut full_result_requests = 0u64;
        let mut first_event_at: Option<f64> = None;
        let mut last_event_at: Option<f64> = None;

        let mut stmt = self
            .conn
            .prepare(
                "SELECT ts, skill, action, platform, caller, repo, meta_json
                 FROM telemetry_events WHERE ts >= ?1 ORDER BY id ASC",
            )
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;

        let rows = stmt
            .query_map(params![cutoff], |r| {
                Ok((
                    r.get::<_, f64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, String>(6)?,
                ))
            })
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;

        for row_res in rows {
            let (ts, sk, act, plat, caller, repo_opt, meta_json) =
                row_res.map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
            if !filter_roots.is_empty() {
                let rstr = repo_opt.as_deref().unwrap_or("");
                if !path_matches_repo_filter(rstr, filter_roots) {
                    continue;
                }
            }

            let meta: Value = serde_json::from_str(&meta_json).unwrap_or(Value::Null);
            *by_skill.entry(sk.clone()).or_insert(0) += 1;
            if caller == "cli" || caller == "python_api" {
                *direct_cli_by_skill.entry(sk.clone()).or_insert(0) += 1;
            } else {
                *internal_or_hook_by_skill.entry(sk.clone()).or_insert(0) += 1;
            }
            *by_platform.entry(plat).or_insert(0) += 1;
            *by_action.entry(format!("{sk}.{act}")).or_insert(0) += 1;

            let out_b = meta.get("output_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
            let out_t = meta.get("output_tokens_est").and_then(|v| v.as_u64()).unwrap_or(0);
            if caller == "hook" || act.starts_with("hook_") {
                hook_injected_bytes += out_b;
                hook_injected_tokens_est += out_t;
            } else {
                tool_output_bytes += out_b;
                tool_output_tokens_est += out_t;
            }

            if let Some(om) = meta.get("output_mode").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                *by_output_mode.entry(om.to_string()).or_insert(0) += 1;
                if sk == "locate" && act == "locate" && om == "full" {
                    full_result_requests += 1;
                }
            }
            if sk == "locate" && act == "expand" {
                expand_calls += 1;
                if meta.get("section").and_then(|v| v.as_str()) == Some("full")
                    || meta.get("output_mode").and_then(|v| v.as_str()) == Some("full")
                {
                    full_result_requests += 1;
                }
            }
            if sk == "memory" && act == "duplicate_recall_suppressed" {
                duplicate_recall_suppressed += meta.get("suppressed").and_then(|v| v.as_u64()).unwrap_or(0);
            }

            total_events += 1;
            first_event_at = Some(first_event_at.map_or(ts, |f| f.min(ts)));
            last_event_at = Some(last_event_at.map_or(ts, |l| l.max(ts)));
        }

        // Silent hook counters
        let mut silent_hook_calls = 0u64;
        let mut b_stmt = self
            .conn
            .prepare("SELECT ts_start, total, by_repo_json FROM silent_hook_hourly_buckets")
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        let b_rows = b_stmt
            .query_map([], |r| {
                let ts_start = r.get::<_, i64>(0)?;
                let raw_total = r.get::<_, i64>(1)?;
                let total = u64::try_from(raw_total)
                    .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(1, raw_total))?;
                let by_repo_json = r.get::<_, String>(2)?;
                Ok((ts_start, total, by_repo_json))
            })
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        for b_res in b_rows {
            let (ts_start, tot, by_repo_json) =
                b_res.map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
            if cutoff > 0.0 && ((ts_start + 3600) as f64) < cutoff {
                continue;
            }
            if !filter_roots.is_empty() {
                let by_repo: BTreeMap<String, u64> =
                    serde_json::from_str(&by_repo_json).unwrap_or_default();
                for (rstr, cnt) in by_repo {
                    if rstr != "_other" && path_matches_repo_filter(&rstr, filter_roots) {
                        silent_hook_calls += cnt;
                    }
                }
            } else {
                silent_hook_calls += tot;
            }
        }

        Ok(TelemetrySummary {
            ok: true,
            since_hours,
            repo_filter: repo_filter_str,
            total_events,
            by_skill,
            direct_cli_by_skill,
            internal_or_hook_by_skill,
            by_platform,
            by_action,
            by_output_mode,
            tool_output_bytes,
            tool_output_tokens_est,
            hook_injected_bytes,
            hook_injected_tokens_est,
            silent_hook_calls,
            duplicate_recall_suppressed,
            expand_calls,
            full_result_requests,
            first_event_at,
            last_event_at,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocateArtifactRecord {
    pub result_id: String,
    pub repo_root: String,
    pub payload_json: String,
    pub created_at: f64,
    pub expires_at: f64,
    pub schema_version: i64,
    pub worktree_root: String,
    pub branch: Option<String>,
    pub head_commit: Option<String>,
    pub dirty_files_digest: String,
    pub captured_files_digest: String,
    pub view_generation_id: String,
    pub payload_blake3: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreArtifactOutcome {
    Stored,
    IdempotentNoop,
}

#[derive(Debug, Error)]
pub enum LocateArtifactError {
    #[error("locate artifact not found: {0}")]
    NotFound(String),
    #[error("ambiguous locate result prefix '{prefix}' matched {count} artifacts")]
    AmbiguousResultPrefix { prefix: String, count: usize },
    #[error("locate artifact id collision on '{result_id}': existing payload differs")]
    ArtifactIdCollision { result_id: String },
    #[error("corrupt locate artifact: {0}")]
    CorruptArtifact(String),
    #[error("locate artifact payload size {actual} exceeds max {max}")]
    PayloadTooLarge { actual: usize, max: usize },
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
}

pub fn compute_locate_payload_blake3(payload_json: &str) -> String {
    priornoesis_core::framed_blake3_hex(&[(b"LOCATE_PAYLOAD", payload_json.as_bytes())])
}

impl CacheDb {
    /// Persist a schema-v2 `locate_artifacts` entry idempotently within bounded row/byte caps (`L5-FINAL-05`).
    pub fn store_locate_artifact(
        &mut self,
        rec: &LocateArtifactRecord,
        now_secs: f64,
    ) -> Result<StoreArtifactOutcome, LocateArtifactError> {
        if rec.payload_json.len() > MAX_LOCATE_ARTIFACT_BYTES {
            return Err(LocateArtifactError::PayloadTooLarge {
                actual: rec.payload_json.len(),
                max: MAX_LOCATE_ARTIFACT_BYTES,
            });
        }
        if !rec.created_at.is_finite()
            || !rec.expires_at.is_finite()
            || rec.expires_at < rec.created_at
            || rec.created_at > now_secs + 60.0
        {
            return Err(LocateArtifactError::CorruptArtifact(
                "invalid created_at/expires_at timestamp before store".to_string(),
            ));
        }
        let computed_b3 = compute_locate_payload_blake3(&rec.payload_json);
        if computed_b3 != rec.payload_blake3 {
            return Err(LocateArtifactError::CorruptArtifact(
                "payload_blake3 does not match payload_json".to_string(),
            ));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| LocateArtifactError::Storage(StorageError::map_sqlite(e, self.budget_ms)))?;

        // Check idempotence vs hash collision (`L5-FINAL-05`)
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT payload_blake3, payload_json FROM locate_artifacts WHERE result_id = ?1",
                params![&rec.result_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| LocateArtifactError::Storage(StorageError::map_sqlite(e, self.budget_ms)))?;
        if let Some((ex_b3, ex_json)) = existing {
            if ex_b3 == rec.payload_blake3 && ex_json == rec.payload_json {
                tx.commit().map_err(|e| {
                    LocateArtifactError::Storage(StorageError::map_sqlite(e, self.budget_ms))
                })?;
                return Ok(StoreArtifactOutcome::IdempotentNoop);
            }
            return Err(LocateArtifactError::ArtifactIdCollision {
                result_id: rec.result_id.clone(),
            });
        }

        // Evict expired entries first
        tx.execute(
            "DELETE FROM locate_artifacts WHERE expires_at <= ?1",
            params![now_secs],
        )
        .map_err(|e| LocateArtifactError::Storage(StorageError::map_sqlite(e, self.budget_ms)))?;

        // Evict oldest rows cleanly until both row count (< 256) and total byte budget fit
        let incoming_len = rec.payload_json.len() as i64;
        loop {
            let (cnt, total_bytes): (i64, i64) = tx
                .query_row(
                    "SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(payload_json AS BLOB))), 0) FROM locate_artifacts",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|e| {
                    LocateArtifactError::Storage(StorageError::map_sqlite(e, self.budget_ms))
                })?;
            if cnt < MAX_LOCATE_ARTIFACT_ROWS as i64
                && total_bytes.saturating_add(incoming_len) <= MAX_LOCATE_CACHE_TOTAL_BYTES as i64
            {
                break;
            }
            let deleted = tx
                .execute(
                    "DELETE FROM locate_artifacts
                     WHERE rowid = (SELECT rowid FROM locate_artifacts ORDER BY created_at ASC, rowid ASC LIMIT 1)",
                    [],
                )
                .map_err(|e| {
                    LocateArtifactError::Storage(StorageError::map_sqlite(e, self.budget_ms))
                })?;
            if deleted == 0 {
                break;
            }
        }

        tx.execute(
            "INSERT INTO locate_artifacts (
                result_id, repo_root, payload_json, created_at, expires_at,
                schema_version, worktree_root, branch, head_commit,
                dirty_files_digest, captured_files_digest, view_generation_id, payload_blake3
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                &rec.result_id,
                &rec.repo_root,
                &rec.payload_json,
                rec.created_at,
                rec.expires_at,
                rec.schema_version,
                &rec.worktree_root,
                &rec.branch,
                &rec.head_commit,
                &rec.dirty_files_digest,
                &rec.captured_files_digest,
                &rec.view_generation_id,
                &rec.payload_blake3,
            ],
        )
        .map_err(|e| LocateArtifactError::Storage(StorageError::map_sqlite(e, self.budget_ms)))?;

        tx.commit().map_err(|e| {
            LocateArtifactError::Storage(StorageError::map_sqlite(e, self.budget_ms))
        })?;
        Ok(StoreArtifactOutcome::Stored)
    }

    /// Resolve a full `loc_<64hex>` ID or unambiguous `>= 8`-hex prefix and perform one coherent
    /// conditional SQLite read inside `BEGIN DEFERRED` enforcing the 2 MiB size ceiling (`L5-FINAL-05`).
    pub fn load_locate_artifact_bounded(
        &mut self,
        id_or_prefix: &str,
        now_secs: f64,
    ) -> Result<LocateArtifactRecord, LocateArtifactError> {
        let trimmed = id_or_prefix.trim();
        let norm_hex = trimmed.strip_prefix("loc_").unwrap_or(trimmed);
        if norm_hex.len() < 8
            || norm_hex.len() > 64
            || !norm_hex.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Err(LocateArtifactError::NotFound(trimmed.to_string()));
        }
        let normalized_id = format!("loc_{}", norm_hex.to_ascii_lowercase());
        let is_exact = norm_hex.len() == 64;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|e| LocateArtifactError::Storage(StorageError::map_sqlite(e, self.budget_ms)))?;

        let target_id = if is_exact {
            normalized_id
        } else {
            let pattern = format!("{normalized_id}%");
            let mut stmt = tx
                .prepare("SELECT result_id FROM locate_artifacts WHERE result_id LIKE ?1 LIMIT 2")
                .map_err(|e| {
                    LocateArtifactError::Storage(StorageError::map_sqlite(e, self.budget_ms))
                })?;
            let matches: Vec<String> = stmt
                .query_map(params![&pattern], |r| r.get(0))
                .map_err(|e| {
                    LocateArtifactError::Storage(StorageError::map_sqlite(e, self.budget_ms))
                })?
                .filter_map(Result::ok)
                .collect();
            drop(stmt);
            match matches.len() {
                0 => return Err(LocateArtifactError::NotFound(trimmed.to_string())),
                1 => matches[0].clone(),
                n => {
                    return Err(LocateArtifactError::AmbiguousResultPrefix {
                        prefix: trimmed.to_string(),
                        count: n,
                    })
                }
            }
        };

        let row = tx
            .query_row(
                "SELECT
                    result_id,
                    repo_root,
                    created_at,
                    expires_at,
                    LENGTH(CAST(payload_json AS BLOB)) AS blob_len,
                    CASE
                        WHEN LENGTH(CAST(payload_json AS BLOB)) <= ?2 THEN payload_json
                        ELSE NULL
                    END AS bounded_payload_json,
                    schema_version,
                    worktree_root,
                    branch,
                    head_commit,
                    dirty_files_digest,
                    captured_files_digest,
                    view_generation_id,
                    payload_blake3
                 FROM locate_artifacts
                 WHERE result_id = ?1",
                params![&target_id, MAX_LOCATE_ARTIFACT_BYTES as i64],
                |r| {
                    let result_id: String = r.get(0)?;
                    let repo_root: String = r.get(1)?;
                    let created_at: Option<f64> = r.get(2)?;
                    let expires_at: Option<f64> = r.get(3)?;
                    let blob_len: i64 = r.get(4)?;
                    let bounded_payload_json: Option<String> = r.get(5)?;
                    let schema_version: i64 = r.get(6)?;
                    let worktree_root: String = r.get(7)?;
                    let branch: Option<String> = r.get(8)?;
                    let head_commit: Option<String> = r.get(9)?;
                    let dirty_files_digest: String = r.get(10)?;
                    let captured_files_digest: String = r.get(11)?;
                    let view_generation_id: String = r.get(12)?;
                    let payload_blake3: String = r.get(13)?;
                    Ok((
                        result_id,
                        repo_root,
                        created_at,
                        expires_at,
                        blob_len,
                        bounded_payload_json,
                        schema_version,
                        worktree_root,
                        branch,
                        head_commit,
                        dirty_files_digest,
                        captured_files_digest,
                        view_generation_id,
                        payload_blake3,
                    ))
                },
            )
            .optional()
            .map_err(|e| LocateArtifactError::Storage(StorageError::map_sqlite(e, self.budget_ms)))?;

        let Some((
            result_id,
            repo_root,
            created_opt,
            expires_opt,
            blob_len,
            bounded_payload_opt,
            schema_version,
            worktree_root,
            branch,
            head_commit,
            dirty_files_digest,
            captured_files_digest,
            view_generation_id,
            payload_blake3,
        )) = row
        else {
            return Err(LocateArtifactError::NotFound(trimmed.to_string()));
        };

        let Some(payload_json) = bounded_payload_opt else {
            return Err(LocateArtifactError::CorruptArtifact(format!(
                "artifact payload length {blob_len} exceeds 2 MiB ceiling ({MAX_LOCATE_ARTIFACT_BYTES})"
            )));
        };
        if blob_len < 0 || blob_len as usize > MAX_LOCATE_ARTIFACT_BYTES {
            return Err(LocateArtifactError::CorruptArtifact(format!(
                "invalid artifact payload blob length {blob_len}"
            )));
        }
        let (Some(created_at), Some(expires_at)) = (created_opt, expires_opt) else {
            return Err(LocateArtifactError::CorruptArtifact(
                "missing or NaN artifact timestamp".to_string(),
            ));
        };
        if !created_at.is_finite()
            || !expires_at.is_finite()
            || expires_at < created_at
            || created_at > now_secs + 60.0
        {
            return Err(LocateArtifactError::CorruptArtifact(format!(
                "corrupt artifact timestamp window created={created_at} expires={expires_at} now={now_secs}"
            )));
        }
        if schema_version != 2 {
            return Err(LocateArtifactError::CorruptArtifact(format!(
                "unsupported schema_version={schema_version}"
            )));
        }
        let actual_b3 = compute_locate_payload_blake3(&payload_json);
        if actual_b3 != payload_blake3 {
            return Err(LocateArtifactError::CorruptArtifact(
                "artifact payload_blake3 checksum mismatch".to_string(),
            ));
        }
        if serde_json::from_str::<Value>(&payload_json).is_err() {
            return Err(LocateArtifactError::CorruptArtifact(
                "artifact payload_json is invalid JSON".to_string(),
            ));
        }

        Ok(LocateArtifactRecord {
            result_id,
            repo_root,
            payload_json,
            created_at,
            expires_at,
            schema_version,
            worktree_root,
            branch,
            head_commit,
            dirty_files_digest,
            captured_files_digest,
            view_generation_id,
            payload_blake3,
        })
    }
}

fn path_matches_repo_filter(ev_repo: &str, filter_roots: &[PathBuf]) -> bool {
    if ev_repo.is_empty() {
        return false;
    }
    let Ok(ev_p) = std::fs::canonicalize(ev_repo) else {
        return false;
    };
    filter_roots.iter().any(|fr| ev_p == *fr || ev_p.starts_with(fr))
}

fn format_utc_hour_key(unix_secs: i64) -> String {
    // Civil date from Unix days (Howard Hinnant algorithm)
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn ws2_silent_hook_bucket_total_checked_conversion_boundaries() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("cache.db");
        let db = CacheDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();

        // 1. Zero total
        db.conn()
            .execute(
                "INSERT INTO silent_hook_hourly_buckets (hour_key, ts_start, total, by_platform_json, by_repo_json)
                 VALUES ('2026-11-27T00', 1795737600, 0, '{}', '{}')",
                [],
            )
            .unwrap();
        let sum_zero = db.query_telemetry(0.0, &[], None).unwrap();
        assert_eq!(sum_zero.silent_hook_calls, 0);

        // 2. Positive totals (42 + 1_000_000)
        db.conn()
            .execute(
                "INSERT INTO silent_hook_hourly_buckets (hour_key, ts_start, total, by_platform_json, by_repo_json)
                 VALUES ('2026-11-27T01', 1795741200, 42, '{}', '{}'),
                        ('2026-11-27T02', 1795744800, 1000000, '{}', '{}')",
                [],
            )
            .unwrap();
        let sum_pos = db.query_telemetry(0.0, &[], None).unwrap();
        assert_eq!(sum_pos.silent_hook_calls, 1_000_042);

        // 3. Negative total (-1) must fail closed with IntegralValueOutOfRange(1, -1)
        db.conn()
            .execute(
                "UPDATE silent_hook_hourly_buckets SET total = -1 WHERE hour_key = '2026-11-27T00'",
                [],
            )
            .unwrap();
        let err_neg = db.query_telemetry(0.0, &[], None).unwrap_err();
        assert!(
            matches!(
                err_neg,
                StorageError::Sqlite(rusqlite::Error::IntegralValueOutOfRange(1, -1))
            ),
            "expected IntegralValueOutOfRange(1, -1), got {err_neg:?}"
        );

        // 4. Minimum i64 total (i64::MIN) must fail closed with IntegralValueOutOfRange(1, i64::MIN)
        db.conn()
            .execute(
                "UPDATE silent_hook_hourly_buckets SET total = ?1 WHERE hour_key = '2026-11-27T00'",
                params![i64::MIN],
            )
            .unwrap();
        let err_min = db.query_telemetry(0.0, &[], None).unwrap_err();
        assert!(
            matches!(
                err_min,
                StorageError::Sqlite(rusqlite::Error::IntegralValueOutOfRange(1, v)) if v == i64::MIN
            ),
            "expected IntegralValueOutOfRange(1, i64::MIN), got {err_min:?}"
        );
    }

    #[test]
    fn v3_to_v4_additive_upgrade_preserves_queue_and_shadow_rows() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("legacy_cache_v3.sqlite");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at REAL NOT NULL);
                 INSERT INTO schema_migrations (version, applied_at) VALUES (3, 100.0);
                 CREATE TABLE anchor_meters (host_session_key TEXT PRIMARY KEY, platform TEXT NOT NULL, session_id TEXT NOT NULL, compact_epoch INTEGER NOT NULL DEFAULT 0, lifecycle_tracked INTEGER NOT NULL DEFAULT 0, last_compact_ts REAL NOT NULL DEFAULT 0.0, meter_json TEXT NOT NULL, updated_at REAL NOT NULL);
                 CREATE TABLE hook_pending_queue (id INTEGER PRIMARY KEY AUTOINCREMENT, host_session_key TEXT NOT NULL, text_hash TEXT NOT NULL, item_json TEXT NOT NULL, boundary_digest TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL, expires_at REAL NOT NULL, UNIQUE(host_session_key, text_hash));
                 CREATE TABLE anchor_shadow_state (scope_key TEXT PRIMARY KEY, git_state_key TEXT NOT NULL, shadow_json TEXT NOT NULL, needs_reinject INTEGER NOT NULL DEFAULT 0, updated_at REAL NOT NULL);
                 CREATE TABLE memory_seen_deliveries (delivery_scope_hash TEXT NOT NULL, shard_id TEXT NOT NULL, compact_epoch INTEGER NOT NULL, state_sig TEXT NOT NULL, channel TEXT NOT NULL, delivered_at REAL NOT NULL, PRIMARY KEY (delivery_scope_hash, shard_id));
                 CREATE TABLE hook_dedup (sig_hash TEXT PRIMARY KEY, created_at REAL NOT NULL);
                 CREATE TABLE locate_artifacts (result_id TEXT PRIMARY KEY, repo_root TEXT NOT NULL, payload_json TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL);
                 CREATE TABLE jev_response_cache (cache_key TEXT PRIMARY KEY, provider TEXT NOT NULL, model TEXT NOT NULL, policy_scope TEXT NOT NULL, response_json TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL);
                 CREATE TABLE jev_circuit_breaker (breaker_key TEXT PRIMARY KEY, tripped_at REAL NOT NULL, http_status INTEGER, message TEXT NOT NULL);
                 CREATE TABLE telemetry_events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, skill TEXT NOT NULL, action TEXT NOT NULL, ok INTEGER NOT NULL, platform TEXT NOT NULL, caller TEXT NOT NULL, repo TEXT, meta_json TEXT NOT NULL DEFAULT '{}');
                 CREATE TABLE silent_hook_hourly_buckets (hour_key TEXT PRIMARY KEY, ts_start INTEGER NOT NULL, total INTEGER NOT NULL DEFAULT 0, by_platform_json TEXT NOT NULL DEFAULT '{}', by_repo_json TEXT NOT NULL DEFAULT '{}');
                 INSERT INTO hook_pending_queue (host_session_key, text_hash, item_json, boundary_digest, created_at, expires_at) VALUES ('claude|s1', 'h1', '{}', 'b1', 10.0, 9999.0);
                 INSERT INTO anchor_shadow_state (scope_key, git_state_key, shadow_json, needs_reinject, updated_at) VALUES ('sk1', 'gk1', '{}', 1, 20.0);
                 PRAGMA user_version = 3;",
            )
            .unwrap();
        }
        let cdb = CacheDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let ver: i64 = cdb.conn().query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        assert_eq!(ver, 4);
        let nonce: String = cdb
            .conn()
            .query_row("SELECT item_nonce FROM hook_pending_queue WHERE text_hash = 'h1'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(nonce, "");
        let (sgen, rep): (i64, i64) = cdb
            .conn()
            .query_row(
                "SELECT shadow_gen, reinject_epoch FROM anchor_shadow_state WHERE scope_key = 'sk1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(sgen, 1);
        assert_eq!(rep, 0);
    }
}
