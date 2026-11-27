use crate::{LockWaitBudget, StorageError};
use jev_core::now_unix_secs;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MAX_SILENT_COUNTER_BUCKETS: usize = 168;
const MAX_REPOS_PER_BUCKET: usize = 32;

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
    updated_at          REAL NOT NULL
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
    result_id           TEXT PRIMARY KEY,
    repo_root           TEXT NOT NULL,
    payload_json        TEXT NOT NULL,
    created_at          REAL NOT NULL,
    expires_at          REAL NOT NULL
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

impl CacheDb {
    pub fn open(path: &Path, budget: LockWaitBudget) -> Result<Self, StorageError> {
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
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(db)
    }

    fn migrate(&mut self) -> Result<(), StorageError> {
        let user_ver: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        if user_ver >= 1 {
            return Ok(());
        }
        self.conn
            .execute_batch(CACHE_SCHEMA_V1)
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        let current_ver: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get(0),
            )
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        if current_ver < 1 {
            self.conn
                .execute(
                    "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (1, ?1)",
                    params![now_unix_secs()],
                )
                .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        }
        self.conn
            .execute_batch("PRAGMA user_version = 1;")
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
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
        if std::env::var("JEV_DISABLE_TELEMETRY").as_deref() == Ok("1") {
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
        if std::env::var("JEV_DISABLE_TELEMETRY").as_deref() == Ok("1") {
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
}
