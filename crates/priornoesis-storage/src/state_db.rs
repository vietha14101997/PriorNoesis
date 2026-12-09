use crate::{LockWaitBudget, StorageError};
use priornoesis_core::now_unix_secs;
use rusqlite::{backup::Backup, params, Connection, InterruptHandle, OpenFlags, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use thiserror::Error;

const STATE_SCHEMA_V1: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version             INTEGER PRIMARY KEY,
    applied_at          REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_store_revisions (
    store_key           TEXT PRIMARY KEY,
    revision            INTEGER NOT NULL DEFAULT 0,
    updated_at          REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_shards (
    id                  TEXT PRIMARY KEY,
    store_key           TEXT NOT NULL,
    kind                TEXT NOT NULL CHECK (kind IN ('OWNER_PREFERENCE','HIDDEN_INVARIANT','COSTLY_DEAD_END')),
    statement           TEXT NOT NULL,
    scope               TEXT NOT NULL CHECK (scope IN ('repository','revision_bound')),
    trust               TEXT NOT NULL CHECK (trust IN ('TENTATIVE','REFERENCE_CONFIRMED','OWNER_CONFIRMED','EVIDENCE_VERIFIED')),
    status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','superseded','archived','forgotten')),
    source_commit       TEXT,
    recorded_branch     TEXT,
    evidence_raw        TEXT,
    evidence_meta_json  TEXT NOT NULL DEFAULT '{}',
    corroboration_count INTEGER NOT NULL DEFAULT 1,
    version             INTEGER NOT NULL DEFAULT 1,
    superseded_by       TEXT,
    created_at          REAL NOT NULL,
    updated_at          REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mem_store_status ON memory_shards(store_key, status, kind);

CREATE TABLE IF NOT EXISTS memory_anchors (
    anchor_id           TEXT PRIMARY KEY,
    shard_id            TEXT NOT NULL REFERENCES memory_shards(id) ON DELETE CASCADE,
    anchor_idx          INTEGER NOT NULL,
    file_path           TEXT NOT NULL,
    symbol_name         TEXT,
    canonical_key       TEXT,
    signature_hash      TEXT,
    fp_v1_legacy        TEXT,
    fp_v2_ast           TEXT,
    last_state          TEXT NOT NULL DEFAULT 'ANCHOR_UNCHANGED',
    UNIQUE(shard_id, anchor_idx)
);
CREATE INDEX IF NOT EXISTS idx_mem_anchor_file ON memory_anchors(file_path, symbol_name);
CREATE INDEX IF NOT EXISTS idx_mem_anchor_ckey ON memory_anchors(canonical_key);

CREATE TABLE IF NOT EXISTS memory_links (
    src_shard_id        TEXT NOT NULL REFERENCES memory_shards(id) ON DELETE CASCADE,
    dst_shard_id        TEXT NOT NULL REFERENCES memory_shards(id) ON DELETE CASCADE,
    link_type           TEXT NOT NULL CHECK (link_type IN ('conflicts_with','supersedes_candidate','superseded_by')),
    PRIMARY KEY (src_shard_id, dst_shard_id, link_type)
);
CREATE INDEX IF NOT EXISTS idx_mem_links_dst ON memory_links(dst_shard_id);

CREATE TABLE IF NOT EXISTS anchor_capsules (
    scope_key           TEXT PRIMARY KEY,
    platform            TEXT NOT NULL,
    repo_root           TEXT NOT NULL,
    worktree_id         TEXT NOT NULL,
    branch              TEXT,
    task_id             TEXT,
    session_id          TEXT,
    role                TEXT,
    handoff             INTEGER NOT NULL DEFAULT 0,
    needs_reinject      INTEGER NOT NULL DEFAULT 0,
    revision            INTEGER NOT NULL DEFAULT 1,
    source_kind         TEXT NOT NULL DEFAULT 'manual',
    capsule_json        TEXT NOT NULL,
    rendered_markdown   TEXT NOT NULL,
    git_snapshot_json   TEXT NOT NULL,
    jev_audit_json      TEXT NOT NULL DEFAULT '{}',
    injected_sessions   TEXT NOT NULL DEFAULT '[]',
    saved_at            REAL NOT NULL,
    checkpoint_id       TEXT NOT NULL DEFAULT '',
    scope_kind          TEXT NOT NULL DEFAULT 'legacy_unresolved',
    save_nonce          TEXT NOT NULL DEFAULT '',
    target_platform     TEXT,
    target_session_id   TEXT,
    claimed_from        TEXT,
    render_version      INTEGER NOT NULL DEFAULT 1,
    reinject_epoch      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_anchor_checkpoint_id ON anchor_capsules(checkpoint_id);
CREATE INDEX IF NOT EXISTS idx_anchor_target ON anchor_capsules(scope_kind, target_platform, target_session_id);

CREATE TABLE IF NOT EXISTS anchor_handoff_claims (
    source_scope_key    TEXT NOT NULL,
    source_revision     INTEGER NOT NULL,
    source_save_nonce   TEXT NOT NULL,
    target_scope_key    TEXT NOT NULL,
    claimed_at          REAL NOT NULL,
    PRIMARY KEY (source_scope_key, source_revision, source_save_nonce, target_scope_key)
);

CREATE TABLE IF NOT EXISTS jev_budget_ledger (
    task_session_key    TEXT PRIMARY KEY,
    requests_used       INTEGER NOT NULL DEFAULT 0,
    input_tokens_used   INTEGER NOT NULL DEFAULT 0,
    cost_nano_usd_used  INTEGER NOT NULL DEFAULT 0,
    updated_at          REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS jev_budget_reservations (
    reservation_id      TEXT PRIMARY KEY,
    task_session_key    TEXT NOT NULL,
    state               TEXT NOT NULL CHECK (state IN ('RESERVED','IN_FLIGHT','SETTLED','UNKNOWN','RELEASED')),
    reserved_requests   INTEGER NOT NULL,
    reserved_tokens     INTEGER NOT NULL,
    reserved_nano_usd   INTEGER NOT NULL,
    actual_nano_usd     INTEGER,
    created_at          REAL NOT NULL,
    expires_at          REAL NOT NULL,
    settled_at          REAL
);

CREATE TABLE IF NOT EXISTS migration_runs (
    run_id              TEXT PRIMARY KEY,
    source_version      TEXT NOT NULL,
    backup_dir          TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('in_progress','completed','rolled_back','failed')),
    summary_json        TEXT NOT NULL,
    started_at          REAL NOT NULL,
    finished_at         REAL
);

CREATE TABLE IF NOT EXISTS migration_items (
    run_id              TEXT NOT NULL REFERENCES migration_runs(run_id) ON DELETE CASCADE,
    item_type           TEXT NOT NULL CHECK (item_type IN ('shard','capsule')),
    item_id             TEXT NOT NULL,
    operation           TEXT NOT NULL CHECK (operation IN ('insert','rebind')),
    store_key           TEXT,
    before_state_json   TEXT,
    PRIMARY KEY (run_id, item_type, item_id)
);
CREATE INDEX IF NOT EXISTS idx_migration_items_run ON migration_items(run_id);
"#;

pub struct StateDb {
    conn: Connection,
    budget_ms: u64,
}

#[cfg(unix)]
fn enforce_owner_private_db_and_sidecars(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    for suffix in ["", "-wal", "-shm"] {
        let p = if suffix.is_empty() {
            path.to_path_buf()
        } else {
            let mut os = path.as_os_str().to_os_string();
            os.push(suffix);
            std::path::PathBuf::from(os)
        };
        if let Ok(md) = std::fs::symlink_metadata(&p) {
            if md.file_type().is_file() && (md.permissions().mode() & 0o077) != 0 {
                let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
            }
        }
    }
}

impl StateDb {
    pub fn open(path: &Path, budget: LockWaitBudget) -> Result<Self, StorageError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            if let Ok(md) = std::fs::symlink_metadata(path) {
                if md.file_type().is_file() {
                    enforce_owner_private_db_and_sidecars(path);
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
        let mut last_err = None;
        for attempt in 0..5 {
            let conn = Connection::open(path).map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
            conn.busy_timeout(Duration::from_millis(budget_ms))
                .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
            match conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = FULL;
                 PRAGMA foreign_keys = ON;",
            ) {
                Ok(()) => {
                    let mut db = Self { conn, budget_ms };
                    match db.migrate() {
                        Ok(()) => {
                            #[cfg(unix)]
                            enforce_owner_private_db_and_sidecars(path);
                            return Ok(db);
                        }
                        Err(e) if e.is_busy() && budget_ms >= 100 && attempt < 4 => {
                            last_err = Some(e);
                            std::thread::sleep(Duration::from_millis(10));
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
                Err(e) => {
                    let se = StorageError::map_sqlite(e, budget_ms);
                    if se.is_busy() && budget_ms >= 100 && attempt < 4 {
                        last_err = Some(se);
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    return Err(se);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| StorageError::BusyTimeout {
            budget_ms,
            message: "database busy during open".to_string(),
        }))
    }

    fn migrate(&mut self) -> Result<(), StorageError> {
        let user_ver: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        if user_ver >= 5 {
            return Ok(());
        }
        let budget_ms = self.budget_ms;
        let now = now_unix_secs();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
        if user_ver == 0 {
            tx.execute_batch(STATE_SCHEMA_V1)
                .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
        } else {
            if user_ver < 2 {
                tx.execute_batch(
                    "CREATE INDEX IF NOT EXISTS idx_mem_links_dst ON memory_links(dst_shard_id);
                     CREATE TABLE IF NOT EXISTS migration_runs_v2 (
                         run_id              TEXT PRIMARY KEY,
                         source_version      TEXT NOT NULL,
                         backup_dir          TEXT NOT NULL,
                         status              TEXT NOT NULL CHECK (status IN ('in_progress','completed','rolled_back','failed')),
                         summary_json        TEXT NOT NULL,
                         started_at          REAL NOT NULL,
                         finished_at         REAL
                     );
                     INSERT OR IGNORE INTO migration_runs_v2
                     SELECT run_id, source_version, backup_dir, status, summary_json, started_at, finished_at
                     FROM migration_runs;
                     DROP TABLE migration_runs;
                     ALTER TABLE migration_runs_v2 RENAME TO migration_runs;",
                )
                .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
            }
            if user_ver < 3 {
                tx.execute_batch(
                    "CREATE TABLE IF NOT EXISTS migration_items (
                         run_id              TEXT NOT NULL REFERENCES migration_runs(run_id) ON DELETE CASCADE,
                         item_type           TEXT NOT NULL CHECK (item_type IN ('shard','capsule')),
                         item_id             TEXT NOT NULL,
                         operation           TEXT NOT NULL CHECK (operation IN ('insert','rebind')),
                         store_key           TEXT,
                         before_state_json   TEXT,
                         PRIMARY KEY (run_id, item_type, item_id)
                     );
                     CREATE INDEX IF NOT EXISTS idx_migration_items_run ON migration_items(run_id);",
                )
                .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
            }
            if user_ver < 4 {
                Self::ensure_anchor_capsules_v4_columns_conn(&tx, budget_ms)?;
            }
            if user_ver < 5 {
                Self::ensure_anchor_capsules_v5_schema_conn(&tx, budget_ms)?;
                Self::ensure_legacy_namespace_revisions_conn(&tx, budget_ms, now)?;
            }
        }
        let current_ver: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get(0),
            )
            .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
        if current_ver < 5 {
            tx.execute(
                "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (5, ?1)",
                params![now],
            )
            .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
        }
        tx.execute_batch("PRAGMA user_version = 5;")
            .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
        tx.commit()
            .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
        Ok(())
    }

    fn ensure_legacy_namespace_revisions_conn(
        conn: &Connection,
        budget_ms: u64,
        now: f64,
    ) -> Result<(), StorageError> {
        let has_shards: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'memory_shards'",
                [],
                |r| r.get(0),
            )
            .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
        if has_shards != 1 {
            return Ok(());
        }
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS memory_store_revisions (
                 store_key           TEXT PRIMARY KEY,
                 revision            INTEGER NOT NULL DEFAULT 0,
                 updated_at          REAL NOT NULL
             );",
        )
        .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
        conn.execute(
            "INSERT OR IGNORE INTO memory_store_revisions (store_key, revision, updated_at)
             SELECT DISTINCT store_key, 1, ?1
             FROM memory_shards
             WHERE typeof(store_key) = 'text'
               AND length(trim(store_key)) > 0
               AND store_key NOT IN (SELECT store_key FROM memory_store_revisions)",
            params![now],
        )
        .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
        Ok(())
    }

    fn ensure_anchor_capsules_v4_columns_conn(
        conn: &Connection,
        budget_ms: u64,
    ) -> Result<(), StorageError> {
        let mut stmt = conn
            .prepare("PRAGMA table_info(anchor_capsules)")
            .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
        let cols: std::collections::HashSet<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|e| StorageError::map_sqlite(e, budget_ms))?
            .filter_map(Result::ok)
            .collect();
        drop(stmt);

        let alters = [
            (
                "checkpoint_id",
                "ALTER TABLE anchor_capsules ADD COLUMN checkpoint_id TEXT NOT NULL DEFAULT ''",
            ),
            (
                "scope_kind",
                "ALTER TABLE anchor_capsules ADD COLUMN scope_kind TEXT NOT NULL DEFAULT 'legacy_unresolved'",
            ),
            (
                "save_nonce",
                "ALTER TABLE anchor_capsules ADD COLUMN save_nonce TEXT NOT NULL DEFAULT ''",
            ),
            (
                "target_platform",
                "ALTER TABLE anchor_capsules ADD COLUMN target_platform TEXT",
            ),
            (
                "target_session_id",
                "ALTER TABLE anchor_capsules ADD COLUMN target_session_id TEXT",
            ),
            (
                "claimed_from",
                "ALTER TABLE anchor_capsules ADD COLUMN claimed_from TEXT",
            ),
            (
                "render_version",
                "ALTER TABLE anchor_capsules ADD COLUMN render_version INTEGER NOT NULL DEFAULT 1",
            ),
        ];
        for (col, ddl) in alters {
            if !cols.contains(col) {
                conn.execute_batch(ddl)
                    .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
            }
        }
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_anchor_checkpoint_id ON anchor_capsules(checkpoint_id);
             CREATE INDEX IF NOT EXISTS idx_anchor_target ON anchor_capsules(scope_kind, target_platform, target_session_id);",
        )
        .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
        Ok(())
    }

    fn ensure_anchor_capsules_v5_schema_conn(
        conn: &Connection,
        budget_ms: u64,
    ) -> Result<(), StorageError> {
        let mut stmt = conn
            .prepare("PRAGMA table_info(anchor_capsules)")
            .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
        let cols: std::collections::HashSet<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|e| StorageError::map_sqlite(e, budget_ms))?
            .filter_map(Result::ok)
            .collect();
        drop(stmt);

        if !cols.contains("reinject_epoch") {
            conn.execute_batch(
                "ALTER TABLE anchor_capsules ADD COLUMN reinject_epoch INTEGER NOT NULL DEFAULT 0",
            )
            .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
        }
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS anchor_handoff_claims (
                 source_scope_key    TEXT NOT NULL,
                 source_revision     INTEGER NOT NULL,
                 source_save_nonce   TEXT NOT NULL,
                 target_scope_key    TEXT NOT NULL,
                 claimed_at          REAL NOT NULL,
                 PRIMARY KEY (source_scope_key, source_revision, source_save_nonce, target_scope_key)
             );",
        )
        .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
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

    /// Snapshot `state.sqlite` safely using SQLite Online Backup API (ADR-004).
    pub fn online_backup(&self, dest_path: &Path) -> Result<(), StorageError> {
        if let Some(parent) = dest_path.parent() {
            priornoesis_core::paths::ensure_private_dir(parent)?;
        }
        let mut dst = Connection::open(dest_path)?;
        let backup = Backup::new(&self.conn, &mut dst)?;
        backup.run_to_completion(128, Duration::from_millis(10), None)?;
        Ok(())
    }

    /// Best-effort secure delete + WAL truncate + VACUUM for `priornoesis memory purge --secure`.
    pub fn secure_vacuum(&self) -> Result<(), StorageError> {
        self.conn
            .execute_batch(
                "PRAGMA secure_delete = ON;
                 PRAGMA wal_checkpoint(TRUNCATE);
                 VACUUM;",
            )
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))
    }

    pub fn integrity_check(&self) -> Result<bool, StorageError> {
        let res: String = self
            .conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        Ok(res.eq_ignore_ascii_case("ok"))
    }

    /// Strict read-only Consumer opener for Phase 3-L4:
    /// - Deferred live WAL entirely to L5 (`WalModeDeferredToL5ReadOnlyUnavailable` BEFORE SQLite open).
    /// - Authorizes ONLY rollback-journal SQLite v3 databases with `header[18..20] == [1, 1]`
    ///   and absent or 0-byte regular `-journal` on a stable, owner-private regular path.
    pub fn open_readonly(path: &Path, budget: LockWaitBudget) -> ReadOnlyStateOpen {
        open_readonly_impl(path, budget, false)
    }

    /// Coordinated strict read-only consumer opener for Phase 3-L5 (`OD-L5-MEM-01`):
    /// - Preserves strict rollback-journal `[1, 1]` handling when database is in DELETE/rollback mode.
    /// - For WAL-mode `[2, 2]` databases, validates parent `0700`, `O_NOFOLLOW`, owner-private regular
    ///   stat + `-wal`/`-shm` sidecars, refuses orphan non-empty `-wal` without `-shm` BEFORE SQLite
    ///   recovery writes (`WalRecoveryRequiresWriter`), opens with `SQLITE_OPEN_READ_ONLY` +
    ///   `PRAGMA query_only = ON`, and verifies post-open `dev`/`ino`, UTF-8 encoding, and schema v3.
    pub fn open_coordinated_wal_reader(path: &Path, budget: LockWaitBudget) -> ReadOnlyStateOpen {
        open_readonly_impl(path, budget, true)
    }

    /// Strict existing-store RW opener for online L5-B budget ledger accounting (`L5-RC03`):
    /// NEVER creates `state.sqlite` and NEVER triggers implicit schema migrations (`user_version != 3`
    /// or missing budget tables fail closed).
    pub fn open_for_budget_ledger(path: &Path, budget: LockWaitBudget) -> Result<Self, StorageError> {
        open_for_budget_ledger_impl(path, budget)
    }

    /// Strictly non-mutating read-only state inspection for `priornoesis migrate --from-v1 --dry-run`.
    /// Never creates directories, files, `-wal`/`-shm` sidecars, or implicit schema migrations,
    /// and supports `user_version` in `1..=5` across rollback-journal, quiescent WAL (`immutable=1`),
    /// and active coordinated WAL+SHM databases.
    pub fn inspect_migration_preview_readonly(
        path: &Path,
        budget: LockWaitBudget,
    ) -> MigrationPreviewState {
        inspect_migration_preview_impl(path, budget)
    }
}

#[derive(Debug, Clone)]
pub struct MigrationPreviewSnapshot {
    pub schema_version: i64,
    pub access_mode: &'static str,
    pub snapshot_consistency: &'static str,
    pub existing_shards: std::collections::HashMap<String, String>,
    pub existing_capsules: std::collections::HashSet<String>,
}

pub enum MigrationPreviewState {
    Absent,
    Inspected(MigrationPreviewSnapshot),
    Unavailable {
        reason: ReadOnlyUnavailableReason,
        detail: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadOnlyAccessMode {
    RollbackJournalStrictNonMutating,
    WalCoordinatedSnapshotReadOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadOnlyUnavailableReason {
    WalModeDeferredToL5ReadOnlyUnavailable,
    WalRecoveryRequiresWriter,
    HotRollbackJournalPresentCannotRecoverReadOnly,
    UnsafeNonRegularPath,
    MalformedDatabase,
    UnsupportedEncoding,
    UnsupportedSchema,
    UnsupportedJournalMode,
    BusyTimeout,
    QueryWorkBudgetExceeded,
    SqliteOpenFailed,
    UnsupportedPlatform,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum QueryWorkError {
    #[error("SQLite query work deadline exceeded")]
    DeadlineExceeded,
}

/// Latched aggregate monotonic deadline guard pairing an `Arc<AtomicBool>` latch with
/// `rusqlite::InterruptHandle`. Checking `check_deadline()` at all 4 checkpoints prevents
/// any subsequent SQL statement from running after timeout expiry.
pub struct SqliteQueryWorkGuard {
    expired: Arc<AtomicBool>,
    deadline: Instant,
    disarmed: Arc<(Mutex<bool>, Condvar)>,
    watchdog: Option<JoinHandle<()>>,
}

impl SqliteQueryWorkGuard {
    pub fn arm(interrupt_handle: InterruptHandle, timeout: Duration) -> Self {
        let expired = Arc::new(AtomicBool::new(false));
        let disarmed = Arc::new((Mutex::new(false), Condvar::new()));
        let deadline = Instant::now() + timeout;

        let expired_bg = Arc::clone(&expired);
        let disarmed_bg = Arc::clone(&disarmed);
        let handle = std::thread::spawn(move || {
            let (lock, cvar) = &*disarmed_bg;
            let mut guard = match lock.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            while !*guard {
                let now = Instant::now();
                if now >= deadline {
                    // Latch expired FIRST, then interrupt any in-flight SQLite VDBE call.
                    expired_bg.store(true, Ordering::Release);
                    interrupt_handle.interrupt();
                    break;
                }
                let rem = deadline.saturating_duration_since(now);
                let (next_g, wait_res) = match cvar.wait_timeout(guard, rem) {
                    Ok(pair) => pair,
                    Err(poisoned) => poisoned.into_inner(),
                };
                guard = next_g;
                if *guard {
                    break;
                }
                if wait_res.timed_out() || Instant::now() >= deadline {
                    expired_bg.store(true, Ordering::Release);
                    interrupt_handle.interrupt();
                    break;
                }
            }
        });

        Self {
            expired,
            deadline,
            disarmed,
            watchdog: Some(handle),
        }
    }

    pub fn is_expired(&self) -> bool {
        if self.expired.load(Ordering::Acquire) {
            return true;
        }
        if Instant::now() >= self.deadline {
            self.expired.store(true, Ordering::Release);
            return true;
        }
        false
    }

    pub fn check_deadline(&self) -> Result<(), QueryWorkError> {
        if self.is_expired() {
            Err(QueryWorkError::DeadlineExceeded)
        } else {
            Ok(())
        }
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }
}

impl Drop for SqliteQueryWorkGuard {
    fn drop(&mut self) {
        {
            let (lock, cvar) = &*self.disarmed;
            let mut guard = match lock.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            *guard = true;
            cvar.notify_all();
        }
        if let Some(h) = self.watchdog.take() {
            let _ = h.join();
        }
    }
}

pub struct ReadOnlyStateDb {
    conn: Connection,
    budget_ms: u64,
    access_mode: ReadOnlyAccessMode,
}

impl ReadOnlyStateDb {
    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn budget_ms(&self) -> u64 {
        self.budget_ms
    }

    pub fn access_mode(&self) -> ReadOnlyAccessMode {
        self.access_mode
    }

    pub fn arm_query_work_guard(&self, timeout: Duration) -> SqliteQueryWorkGuard {
        SqliteQueryWorkGuard::arm(self.conn.get_interrupt_handle(), timeout)
    }
}

pub enum ReadOnlyStateOpen {
    Absent,
    Opened(ReadOnlyStateDb),
    Unavailable {
        reason: ReadOnlyUnavailableReason,
        detail: String,
    },
}

fn unavailable(reason: ReadOnlyUnavailableReason, detail: impl Into<String>) -> ReadOnlyStateOpen {
    ReadOnlyStateOpen::Unavailable {
        reason,
        detail: detail.into(),
    }
}

#[cfg(unix)]
enum ParentLookup {
    Absent,
    Opened(std::os::unix::io::OwnedFd),
    Unsafe(String),
    Io(std::io::Error),
}

#[cfg(unix)]
fn open_parent_dir_componentwise_nofollow(parent: &Path) -> ParentLookup {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    let abs = if parent.as_os_str().is_empty() {
        match std::env::current_dir() {
            Ok(d) => d,
            Err(e) => return ParentLookup::Io(e),
        }
    } else if parent.is_absolute() {
        parent.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(d) => d.join(parent),
            Err(e) => return ParentLookup::Io(e),
        }
    };

    let slash = CString::new("/").expect("static slash");
    let root_raw = unsafe {
        libc::open(
            slash.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_raw < 0 {
        return ParentLookup::Io(std::io::Error::last_os_error());
    }
    let mut cur_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };
    let mut depth = 0usize;

    for comp in abs.components() {
        match comp {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::ParentDir | std::path::Component::Prefix(_) => {
                return ParentLookup::Unsafe(format!(
                    "parent path '{}' contains unsupported traversal component",
                    parent.display()
                ));
            }
            std::path::Component::Normal(seg) => {
                let Ok(seg_c) = CString::new(seg.as_bytes()) else {
                    return ParentLookup::Unsafe("NUL byte in parent path".to_string());
                };
                let next_raw = unsafe {
                    libc::openat(
                        cur_fd.as_raw_fd(),
                        seg_c.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if next_raw >= 0 {
                    cur_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
                    depth += 1;
                    continue;
                }
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOENT) {
                    return ParentLookup::Absent;
                }
                let is_macos_alias = cfg!(target_os = "macos")
                    && depth == 0
                    && matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR))
                    && matches!(seg.to_str(), Some("var" | "tmp" | "etc"));
                if is_macos_alias {
                    let priv_c = CString::new("private").expect("static private");
                    let priv_raw = unsafe {
                        libc::openat(
                            cur_fd.as_raw_fd(),
                            priv_c.as_ptr(),
                            libc::O_RDONLY
                                | libc::O_DIRECTORY
                                | libc::O_NOFOLLOW
                                | libc::O_CLOEXEC,
                        )
                    };
                    if priv_raw < 0 {
                        let pe = std::io::Error::last_os_error();
                        if pe.raw_os_error() == Some(libc::ENOENT) {
                            return ParentLookup::Absent;
                        }
                        return ParentLookup::Io(pe);
                    }
                    let priv_fd = unsafe { OwnedFd::from_raw_fd(priv_raw) };
                    let target_raw = unsafe {
                        libc::openat(
                            priv_fd.as_raw_fd(),
                            seg_c.as_ptr(),
                            libc::O_RDONLY
                                | libc::O_DIRECTORY
                                | libc::O_NOFOLLOW
                                | libc::O_CLOEXEC,
                        )
                    };
                    if target_raw < 0 {
                        let te = std::io::Error::last_os_error();
                        if te.raw_os_error() == Some(libc::ENOENT) {
                            return ParentLookup::Absent;
                        }
                        return ParentLookup::Unsafe(format!(
                            "parent dir '{}' traversal failed: {te}",
                            parent.display()
                        ));
                    }
                    cur_fd = unsafe { OwnedFd::from_raw_fd(target_raw) };
                    depth += 1;
                    continue;
                }
                if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
                    return ParentLookup::Unsafe(format!(
                        "parent directory '{}' traverses symlink or non-directory",
                        parent.display()
                    ));
                }
                return ParentLookup::Unsafe(format!(
                    "parent directory '{}' open failed: {err}",
                    parent.display()
                ));
            }
        }
    }
    ParentLookup::Opened(cur_fd)
}

#[cfg(unix)]
fn check_owner_private_regular_stat(st: &libc::stat, label: &str) -> Result<(), String> {
    let euid = unsafe { libc::geteuid() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(format!("{label} is not a regular file"));
    }
    if st.st_uid != euid {
        return Err(format!("{label} owner uid {} != euid {}", st.st_uid, euid));
    }
    if (st.st_mode & 0o077) != 0 {
        return Err(format!(
            "{label} has unsafe group/other permissions {:o}",
            st.st_mode & 0o777
        ));
    }
    if st.st_nlink != 1 {
        return Err(format!("{label} link count {} != 1", st.st_nlink));
    }
    Ok(())
}

#[cfg(unix)]
fn check_wal_or_shm_sidecar(
    parent_fd: &std::os::unix::io::OwnedFd,
    base_name: &std::ffi::OsStr,
    suffix: &[u8],
    label: &str,
) -> Result<Option<i64>, (ReadOnlyUnavailableReason, String)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    let mut side_bytes = base_name.as_bytes().to_vec();
    side_bytes.extend_from_slice(suffix);
    let Ok(side_c) = CString::new(side_bytes) else {
        return Err((
            ReadOnlyUnavailableReason::UnsafeNonRegularPath,
            format!("{label} path contains NUL"),
        ));
    };
    let raw = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            side_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if raw < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err((
            ReadOnlyUnavailableReason::UnsafeNonRegularPath,
            format!("{label} sidecar unsafe or unreadable: {err}"),
        ));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err((
            ReadOnlyUnavailableReason::UnsafeNonRegularPath,
            format!("{label} fstat failed: {}", std::io::Error::last_os_error()),
        ));
    }
    if let Err(msg) = check_owner_private_regular_stat(&st, label) {
        return Err((ReadOnlyUnavailableReason::UnsafeNonRegularPath, msg));
    }
    Ok(Some(st.st_size))
}

#[cfg(unix)]
fn open_readonly_impl(path: &Path, budget: LockWaitBudget, allow_wal: bool) -> ReadOnlyStateOpen {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    let Some(parent) = path.parent() else {
        return unavailable(
            ReadOnlyUnavailableReason::UnsafeNonRegularPath,
            "state db path has no parent directory",
        );
    };
    let Some(file_name) = path.file_name() else {
        return unavailable(
            ReadOnlyUnavailableReason::UnsafeNonRegularPath,
            "state db path has no file name",
        );
    };
    let parent_fd = match open_parent_dir_componentwise_nofollow(parent) {
        ParentLookup::Absent => return ReadOnlyStateOpen::Absent,
        ParentLookup::Opened(fd) => fd,
        ParentLookup::Unsafe(msg) => {
            return unavailable(ReadOnlyUnavailableReason::UnsafeNonRegularPath, msg);
        }
        ParentLookup::Io(e) => {
            return unavailable(
                ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                format!("parent lookup io error: {e}"),
            );
        }
    };

    let mut parent_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(parent_fd.as_raw_fd(), &mut parent_st) } != 0 {
        return unavailable(
            ReadOnlyUnavailableReason::UnsafeNonRegularPath,
            format!("parent fstat failed: {}", std::io::Error::last_os_error()),
        );
    }
    let euid = unsafe { libc::geteuid() };
    if (parent_st.st_mode & libc::S_IFMT) != libc::S_IFDIR
        || parent_st.st_uid != euid
        || (parent_st.st_mode & 0o077) != 0
    {
        return unavailable(
            ReadOnlyUnavailableReason::UnsafeNonRegularPath,
            format!(
                "parent directory has unsafe owner/mode ({:o})",
                parent_st.st_mode & 0o777
            ),
        );
    }

    let Ok(leaf_c) = CString::new(file_name.as_bytes()) else {
        return unavailable(
            ReadOnlyUnavailableReason::UnsafeNonRegularPath,
            "state db file name contains NUL",
        );
    };
    let leaf_raw = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            leaf_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if leaf_raw < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return ReadOnlyStateOpen::Absent;
        }
        return unavailable(
            ReadOnlyUnavailableReason::UnsafeNonRegularPath,
            format!("state db leaf open failed: {err}"),
        );
    }
    let leaf_fd = unsafe { OwnedFd::from_raw_fd(leaf_raw) };
    let mut pre_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(leaf_fd.as_raw_fd(), &mut pre_st) } != 0 {
        return unavailable(
            ReadOnlyUnavailableReason::UnsafeNonRegularPath,
            format!("state db leaf fstat failed: {}", std::io::Error::last_os_error()),
        );
    }
    if let Err(msg) = check_owner_private_regular_stat(&pre_st, "state_db") {
        return unavailable(ReadOnlyUnavailableReason::UnsafeNonRegularPath, msg);
    }
    let pre_dev = pre_st.st_dev;
    let pre_ino = pre_st.st_ino;

    let mut hdr = [0u8; 100];
    let mut leaf_file = std::fs::File::from(leaf_fd);
    let mut filled = 0usize;
    while filled < 100 {
        match leaf_file.read(&mut hdr[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return unavailable(
                    ReadOnlyUnavailableReason::MalformedDatabase,
                    format!("failed reading SQLite header: {e}"),
                );
            }
        }
    }
    if filled < 100 || &hdr[0..16] != b"SQLite format 3\0" {
        return unavailable(
            ReadOnlyUnavailableReason::MalformedDatabase,
            "missing or invalid SQLite format 3 header",
        );
    }
    let header_is_wal = hdr[18] == 2 && hdr[19] == 2;
    if !allow_wal && (hdr[18] == 2 || hdr[19] == 2) {
        return unavailable(
            ReadOnlyUnavailableReason::WalModeDeferredToL5ReadOnlyUnavailable,
            "WAL-mode SQLite databases are deferred to L5; read-only open refused before SQLite open",
        );
    }
    let text_encoding = u32::from_be_bytes([hdr[56], hdr[57], hdr[58], hdr[59]]);
    if !header_is_wal && text_encoding != 1 {
        return unavailable(
            ReadOnlyUnavailableReason::UnsupportedEncoding,
            format!("SQLite text encoding code {text_encoding} != 1 (UTF-8)"),
        );
    }
    if header_is_wal && !matches!(text_encoding, 0 | 1) {
        return unavailable(
            ReadOnlyUnavailableReason::UnsupportedEncoding,
            format!("SQLite WAL text encoding code {text_encoding} unsupported (expected UTF-8)"),
        );
    }
    if !((hdr[18] == 1 && hdr[19] == 1) || (allow_wal && header_is_wal)) {
        return unavailable(
            ReadOnlyUnavailableReason::UnsupportedJournalMode,
            format!(
                "unsupported SQLite file-format write/read versions [{}, {}]",
                hdr[18], hdr[19]
            ),
        );
    }

    if header_is_wal {
        let wal_sz = match check_wal_or_shm_sidecar(&parent_fd, file_name, b"-wal", "state_db-wal") {
            Ok(v) => v,
            Err((r, m)) => return unavailable(r, m),
        };
        let shm_sz = match check_wal_or_shm_sidecar(&parent_fd, file_name, b"-shm", "state_db-shm") {
            Ok(v) => v,
            Err((r, m)) => return unavailable(r, m),
        };
        if shm_sz.is_none() && wal_sz.is_some_and(|s| s > 0) {
            return unavailable(
                ReadOnlyUnavailableReason::WalRecoveryRequiresWriter,
                format!(
                    "uncheckpointed non-empty -wal ({} bytes) without -shm requires writer recovery",
                    wal_sz.unwrap_or(0)
                ),
            );
        }
        if shm_sz.is_none() && (parent_st.st_mode & 0o200) == 0 {
            return unavailable(
                ReadOnlyUnavailableReason::WalRecoveryRequiresWriter,
                "parent directory lacks write bit for transient -shm coordination",
            );
        }
    } else {
        // Inspect `<db>-journal` strictly via O_NOFOLLOW + O_NONBLOCK before opening SQLite.
        let mut journal_bytes = file_name.as_bytes().to_vec();
        journal_bytes.extend_from_slice(b"-journal");
        let Ok(journal_c) = CString::new(journal_bytes) else {
            return unavailable(
                ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                "journal path contains NUL",
            );
        };
        let j_raw = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                journal_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if j_raw < 0 {
            let j_err = std::io::Error::last_os_error();
            if j_err.raw_os_error() != Some(libc::ENOENT) {
                return unavailable(
                    ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                    format!("rollback journal sidecar unsafe or unreadable: {j_err}"),
                );
            }
        } else {
            let j_fd = unsafe { OwnedFd::from_raw_fd(j_raw) };
            let mut j_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(j_fd.as_raw_fd(), &mut j_st) } != 0 {
                return unavailable(
                    ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                    format!("journal fstat failed: {}", std::io::Error::last_os_error()),
                );
            }
            if (j_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                || j_st.st_uid != euid
                || j_st.st_nlink != 1
            {
                return unavailable(
                    ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                    "rollback journal sidecar is non-regular, hardlinked, or wrong owner",
                );
            }
            if j_st.st_size > 0 {
                return unavailable(
                    ReadOnlyUnavailableReason::HotRollbackJournalPresentCannotRecoverReadOnly,
                    format!(
                        "non-empty rollback journal ({} bytes) cannot recover read-only",
                        j_st.st_size
                    ),
                );
            }
        }
    }

    let budget_ms = budget.millis();
    let conn = match Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        Ok(c) => c,
        Err(e) => {
            return map_sqlite_open_err(e, budget_ms, allow_wal && header_is_wal);
        }
    };

    // Post-open stable-path identity verification (re-open leaf via O_NOFOLLOW and compare dev/ino).
    let post_raw = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            leaf_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if post_raw < 0 {
        return unavailable(
            ReadOnlyUnavailableReason::UnsafeNonRegularPath,
            format!(
                "post-open leaf verification failed: {}",
                std::io::Error::last_os_error()
            ),
        );
    }
    let post_fd = unsafe { OwnedFd::from_raw_fd(post_raw) };
    let mut post_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(post_fd.as_raw_fd(), &mut post_st) } != 0 {
        return unavailable(
            ReadOnlyUnavailableReason::UnsafeNonRegularPath,
            format!("post-open fstat failed: {}", std::io::Error::last_os_error()),
        );
    }
    if let Err(msg) = check_owner_private_regular_stat(&post_st, "state_db(post-open)") {
        return unavailable(ReadOnlyUnavailableReason::UnsafeNonRegularPath, msg);
    }
    if post_st.st_dev != pre_dev || post_st.st_ino != pre_ino {
        return unavailable(
            ReadOnlyUnavailableReason::UnsafeNonRegularPath,
            "state_db pathname identity changed during open",
        );
    }

    if let Err(e) = conn.busy_timeout(Duration::from_millis(budget_ms)) {
        return map_sqlite_open_err(e, budget_ms, allow_wal && header_is_wal);
    }
    if let Err(e) = conn.execute_batch("PRAGMA query_only = ON;") {
        return map_sqlite_open_err(e, budget_ms, allow_wal && header_is_wal);
    }

    let encoding: String = match conn.query_row("PRAGMA encoding", [], |r| r.get(0)) {
        Ok(v) => v,
        Err(e) => return map_sqlite_open_err(e, budget_ms, allow_wal && header_is_wal),
    };
    if !encoding.eq_ignore_ascii_case("UTF-8") {
        return unavailable(
            ReadOnlyUnavailableReason::UnsupportedEncoding,
            format!("PRAGMA encoding = '{encoding}' != 'UTF-8'"),
        );
    }

    let journal_mode: String = match conn.query_row("PRAGMA journal_mode", [], |r| r.get(0)) {
        Ok(v) => v,
        Err(e) => return map_sqlite_open_err(e, budget_ms, allow_wal && header_is_wal),
    };
    let access_mode = if journal_mode.eq_ignore_ascii_case("wal") {
        if !allow_wal {
            return unavailable(
                ReadOnlyUnavailableReason::WalModeDeferredToL5ReadOnlyUnavailable,
                "post-open PRAGMA journal_mode transitioned to wal",
            );
        }
        ReadOnlyAccessMode::WalCoordinatedSnapshotReadOnly
    } else if matches!(
        journal_mode.to_ascii_lowercase().as_str(),
        "delete" | "truncate" | "persist" | "memory"
    ) {
        ReadOnlyAccessMode::RollbackJournalStrictNonMutating
    } else {
        return unavailable(
            ReadOnlyUnavailableReason::UnsupportedJournalMode,
            format!("unsupported PRAGMA journal_mode '{journal_mode}'"),
        );
    };

    let user_ver: i64 = match conn.query_row("PRAGMA user_version", [], |r| r.get(0)) {
        Ok(v) => v,
        Err(e) => return map_sqlite_open_err(e, budget_ms, allow_wal && header_is_wal),
    };
    if !matches!(user_ver, 3..=5) {
        return unavailable(
            ReadOnlyUnavailableReason::UnsupportedSchema,
            format!("PRAGMA user_version = {user_ver} not in (3, 4, 5)"),
        );
    }

    for tbl in ["memory_shards", "memory_anchors", "memory_links"] {
        let found: i64 = match conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            params![tbl],
            |r| r.get(0),
        ) {
            Ok(v) => v,
            Err(e) => return map_sqlite_open_err(e, budget_ms, allow_wal && header_is_wal),
        };
        if found != 1 {
            return unavailable(
                ReadOnlyUnavailableReason::UnsupportedSchema,
                format!("required table '{tbl}' missing"),
            );
        }
    }

    ReadOnlyStateOpen::Opened(ReadOnlyStateDb {
        conn,
        budget_ms,
        access_mode,
    })
}

#[cfg(unix)]
fn open_for_budget_ledger_impl(path: &Path, budget: LockWaitBudget) -> Result<StateDb, StorageError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    let parent = path
        .parent()
        .ok_or_else(|| StorageError::UnsafePath("state db path has no parent".into()))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| StorageError::UnsafePath("state db path has no file name".into()))?;
    let parent_fd = match open_parent_dir_componentwise_nofollow(parent) {
        ParentLookup::Opened(fd) => fd,
        ParentLookup::Absent => {
            return Err(StorageError::InvalidInput(
                "state.sqlite parent directory absent; refusing implicit budget store creation"
                    .into(),
            ))
        }
        ParentLookup::Unsafe(msg) => return Err(StorageError::UnsafePath(msg)),
        ParentLookup::Io(e) => return Err(StorageError::Io(e)),
    };
    let mut parent_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(parent_fd.as_raw_fd(), &mut parent_st) } != 0 {
        return Err(StorageError::Io(std::io::Error::last_os_error()));
    }
    let euid = unsafe { libc::geteuid() };
    if (parent_st.st_mode & libc::S_IFMT) != libc::S_IFDIR
        || parent_st.st_uid != euid
        || (parent_st.st_mode & 0o077) != 0
    {
        return Err(StorageError::UnsafePath(
            "state db parent directory has unsafe owner or permissions".into(),
        ));
    }
    let leaf_c = CString::new(file_name.as_bytes())
        .map_err(|_| StorageError::UnsafePath("state db file name contains NUL".into()))?;
    let leaf_raw = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            leaf_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if leaf_raw < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Err(StorageError::InvalidInput(
                "state.sqlite missing; refusing implicit budget store creation".into(),
            ));
        }
        return Err(StorageError::UnsafePath(format!("state db leaf open failed: {err}")));
    }
    let leaf_fd = unsafe { OwnedFd::from_raw_fd(leaf_raw) };
    let mut leaf_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(leaf_fd.as_raw_fd(), &mut leaf_st) } != 0 {
        return Err(StorageError::Io(std::io::Error::last_os_error()));
    }
    check_owner_private_regular_stat(&leaf_st, "state_db")
        .map_err(StorageError::UnsafePath)?;
    drop(leaf_fd);

    let budget_ms = budget.millis();
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
    conn.busy_timeout(Duration::from_millis(budget_ms))
        .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
    conn.execute_batch("PRAGMA foreign_keys = ON;")
        .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;

    let user_ver: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
    if !matches!(user_ver, 3..=5) {
        return Err(StorageError::InvalidInput(format!(
            "unsupported state.sqlite user_version={user_ver} (expected 3, 4, or 5); refusing migration during budget access"
        )));
    }
    for tbl in ["jev_budget_ledger", "jev_budget_reservations"] {
        let found: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                params![tbl],
                |r| r.get(0),
            )
            .map_err(|e| StorageError::map_sqlite(e, budget_ms))?;
        if found != 1 {
            return Err(StorageError::InvalidInput(format!(
                "missing required budget table '{tbl}'; refusing migration during budget access"
            )));
        }
    }
    Ok(StateDb { conn, budget_ms })
}

#[cfg(unix)]
fn preview_unavail(reason: ReadOnlyUnavailableReason, detail: impl Into<String>) -> MigrationPreviewState {
    MigrationPreviewState::Unavailable {
        reason,
        detail: detail.into(),
    }
}

#[cfg(unix)]
fn map_preview_sqlite_err(
    err: rusqlite::Error,
    budget_ms: u64,
    is_wal_mode: bool,
) -> MigrationPreviewState {
    match &err {
        rusqlite::Error::InvalidColumnType(..)
        | rusqlite::Error::FromSqlConversionFailure(..)
        | rusqlite::Error::InvalidColumnIndex(..)
        | rusqlite::Error::InvalidColumnName(..) => {
            return preview_unavail(ReadOnlyUnavailableReason::MalformedDatabase, err.to_string());
        }
        _ => {}
    }
    match map_sqlite_open_err(err, budget_ms, is_wal_mode) {
        ReadOnlyStateOpen::Unavailable { reason, detail } => MigrationPreviewState::Unavailable { reason, detail },
        ReadOnlyStateOpen::Absent => MigrationPreviewState::Absent,
        ReadOnlyStateOpen::Opened(_) => unreachable!(),
    }
}

#[cfg(unix)]
fn encode_sqlite_uri_path(abs_path: &Path) -> Result<String, String> {
    let raw = abs_path
        .to_str()
        .ok_or_else(|| "state_db path is not valid UTF-8 for SQLite URI".to_string())?;
    let mut out = String::with_capacity(raw.len() + 16);
    for ch in raw.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '?' => out.push_str("%3F"),
            '#' => out.push_str("%23"),
            c => out.push(c),
        }
    }
    Ok(out)
}

#[cfg(unix)]
fn inspect_migration_preview_impl(path: &Path, budget: LockWaitBudget) -> MigrationPreviewState {
    inspect_migration_preview_with_hook(path, budget, || {})
}

#[cfg(unix)]
fn inspect_migration_preview_with_hook<F>(
    path: &Path,
    budget: LockWaitBudget,
    mut between_queries_hook: F,
) -> MigrationPreviewState
where
    F: FnMut(),
{
    use std::collections::{HashMap, HashSet};
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    let Some(parent) = path.parent() else {
        return preview_unavail(
            ReadOnlyUnavailableReason::UnsafeNonRegularPath,
            "state db path has no parent directory",
        );
    };
    let Some(file_name) = path.file_name() else {
        return preview_unavail(
            ReadOnlyUnavailableReason::UnsafeNonRegularPath,
            "state db path has no file name",
        );
    };

    let parent_fd = match open_parent_dir_componentwise_nofollow(parent) {
        ParentLookup::Absent => return MigrationPreviewState::Absent,
        ParentLookup::Opened(fd) => fd,
        ParentLookup::Unsafe(msg) => {
            return preview_unavail(ReadOnlyUnavailableReason::UnsafeNonRegularPath, msg);
        }
        ParentLookup::Io(e) => {
            return preview_unavail(
                ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                format!("parent lookup io error: {e}"),
            );
        }
    };

    let mut parent_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(parent_fd.as_raw_fd(), &mut parent_st) } != 0 {
        return preview_unavail(
            ReadOnlyUnavailableReason::UnsafeNonRegularPath,
            format!("parent fstat failed: {}", std::io::Error::last_os_error()),
        );
    }
    let euid = unsafe { libc::geteuid() };
    if (parent_st.st_mode & libc::S_IFMT) != libc::S_IFDIR
        || parent_st.st_uid != euid
        || (parent_st.st_mode & 0o077) != 0
    {
        return preview_unavail(
            ReadOnlyUnavailableReason::UnsafeNonRegularPath,
            format!(
                "parent directory has unsafe owner/mode ({:o})",
                parent_st.st_mode & 0o777
            ),
        );
    }

    let Ok(leaf_c) = CString::new(file_name.as_bytes()) else {
        return preview_unavail(
            ReadOnlyUnavailableReason::UnsafeNonRegularPath,
            "state db file name contains NUL",
        );
    };
    let abs_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(path),
            Err(e) => {
                return preview_unavail(
                    ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                    format!("failed resolving cwd for state db: {e}"),
                );
            }
        }
    };

    // Allow at most 1 retry if a quiescent closed-WAL snapshot transitions to active WAL mid-read.
    for _attempt in 0..2 {
        let leaf_raw = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                leaf_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if leaf_raw < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return MigrationPreviewState::Absent;
            }
            return preview_unavail(
                ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                format!("state db leaf open failed: {err}"),
            );
        }
        let leaf_fd = unsafe { OwnedFd::from_raw_fd(leaf_raw) };
        let mut pre_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(leaf_fd.as_raw_fd(), &mut pre_st) } != 0 {
            return preview_unavail(
                ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                format!("state db leaf fstat failed: {}", std::io::Error::last_os_error()),
            );
        }
        if let Err(msg) = check_owner_private_regular_stat(&pre_st, "state_db") {
            return preview_unavail(ReadOnlyUnavailableReason::UnsafeNonRegularPath, msg);
        }

        let mut hdr = [0u8; 100];
        let mut leaf_file = std::fs::File::from(leaf_fd);
        let mut filled = 0usize;
        while filled < 100 {
            match leaf_file.read(&mut hdr[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return preview_unavail(
                        ReadOnlyUnavailableReason::MalformedDatabase,
                        format!("failed reading SQLite header: {e}"),
                    );
                }
            }
        }
        if filled < 100 || &hdr[0..16] != b"SQLite format 3\0" {
            return preview_unavail(
                ReadOnlyUnavailableReason::MalformedDatabase,
                "missing or invalid SQLite format 3 header",
            );
        }

        let header_is_wal = hdr[18] == 2 && hdr[19] == 2;
        let header_is_rollback = hdr[18] == 1 && hdr[19] == 1;
        if !header_is_wal && !header_is_rollback {
            return preview_unavail(
                ReadOnlyUnavailableReason::UnsupportedJournalMode,
                format!("unsupported SQLite file-format versions [{}, {}]", hdr[18], hdr[19]),
            );
        }
        let text_encoding = u32::from_be_bytes([hdr[56], hdr[57], hdr[58], hdr[59]]);
        if (!header_is_wal && text_encoding != 1) || (header_is_wal && !matches!(text_encoding, 0 | 1)) {
            return preview_unavail(
                ReadOnlyUnavailableReason::UnsupportedEncoding,
                format!("SQLite text encoding code {text_encoding} unsupported (expected UTF-8)"),
            );
        }

        let mut used_immutable = false;

        let (access_mode, snapshot_consistency) = if header_is_wal {
            let wal_sz = match check_wal_or_shm_sidecar(&parent_fd, file_name, b"-wal", "state_db-wal") {
                Ok(v) => v,
                Err((r, m)) => return preview_unavail(r, m),
            };
            let shm_sz = match check_wal_or_shm_sidecar(&parent_fd, file_name, b"-shm", "state_db-shm") {
                Ok(v) => v,
                Err((r, m)) => return preview_unavail(r, m),
            };

            match (wal_sz, shm_sz) {
                (None, None) => {
                    // Quiescent-state assumption: no WAL/SHM sidecars exist before open, so `immutable=1`
                    // avoids creating `-wal`/`-shm` or mutating `dir_mtime` on closed WAL files.
                    // Subsequent stat/header/sidecar verification is a best-effort concurrency detector,
                    // NOT proof of universal immunity against concurrent filesystem changes.
                    used_immutable = true;
                    ("wal_quiescent_immutable_readonly", "quiescent_immutable_best_effort")
                }
                (Some(_), Some(s)) if s > 0 => (
                    // Active/coordinated WAL+SHM: normal SQLite read coordination may update ephemeral
                    // reader slot metadata inside existing `-shm` without persistently mutating DB/`-wal`.
                    "wal_coordinated_snapshot_readonly",
                    "sqlite_read_transaction_snapshot",
                ),
                (Some(w), None) => {
                    return preview_unavail(
                        ReadOnlyUnavailableReason::WalRecoveryRequiresWriter,
                        format!(
                            "WAL sidecar present ({w} bytes) without -shm requires writer recovery or quiescence"
                        ),
                    );
                }
                (None, Some(s)) => {
                    return preview_unavail(
                        ReadOnlyUnavailableReason::WalRecoveryRequiresWriter,
                        format!(
                            "orphan -shm sidecar ({s} bytes) without -wal requires writer recovery or quiescence"
                        ),
                    );
                }
                (Some(_), Some(_)) => {
                    return preview_unavail(
                        ReadOnlyUnavailableReason::WalRecoveryRequiresWriter,
                        "0-byte uninitialized -shm requires writer recovery",
                    );
                }
            }
        } else {
            // Rollback-journal database: inspect `<db>-journal` via O_NOFOLLOW before SQLite open.
            let mut journal_bytes = file_name.as_bytes().to_vec();
            journal_bytes.extend_from_slice(b"-journal");
            let Ok(journal_c) = CString::new(journal_bytes) else {
                return preview_unavail(
                    ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                    "journal path contains NUL",
                );
            };
            let j_raw = unsafe {
                libc::openat(
                    parent_fd.as_raw_fd(),
                    journal_c.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                )
            };
            if j_raw < 0 {
                let j_err = std::io::Error::last_os_error();
                if j_err.raw_os_error() != Some(libc::ENOENT) {
                    return preview_unavail(
                        ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                        format!("rollback journal sidecar unsafe or unreadable: {j_err}"),
                    );
                }
            } else {
                let j_fd = unsafe { OwnedFd::from_raw_fd(j_raw) };
                let mut j_st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(j_fd.as_raw_fd(), &mut j_st) } != 0 {
                    return preview_unavail(
                        ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                        format!("journal fstat failed: {}", std::io::Error::last_os_error()),
                    );
                }
                if (j_st.st_mode & libc::S_IFMT) != libc::S_IFREG || j_st.st_uid != euid || j_st.st_nlink != 1 {
                    return preview_unavail(
                        ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                        "rollback journal sidecar is non-regular, hardlinked, or wrong owner",
                    );
                }
                if j_st.st_size > 0 {
                    return preview_unavail(
                        ReadOnlyUnavailableReason::HotRollbackJournalPresentCannotRecoverReadOnly,
                        format!("non-empty rollback journal ({} bytes) cannot recover read-only", j_st.st_size),
                    );
                }
            }
            ("rollback_journal_readonly", "sqlite_read_transaction_snapshot")
        };

        let budget_ms = budget.millis();
        let mut conn = if used_immutable {
            let enc = match encode_sqlite_uri_path(&abs_path) {
                Ok(s) => s,
                Err(msg) => return preview_unavail(ReadOnlyUnavailableReason::UnsafeNonRegularPath, msg),
            };
            let uri = format!("file:{enc}?mode=ro&immutable=1");
            match Connection::open_with_flags(
                uri,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            ) {
                Ok(c) => c,
                Err(e) => return map_preview_sqlite_err(e, budget_ms, header_is_wal),
            }
        } else {
            match Connection::open_with_flags(
                &abs_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            ) {
                Ok(c) => c,
                Err(e) => return map_preview_sqlite_err(e, budget_ms, header_is_wal),
            }
        };

        // Post-open stable-path identity verification (dev/ino match).
        let post_open_raw = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                leaf_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if post_open_raw < 0 {
            return preview_unavail(
                ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                format!("post-open leaf verification failed: {}", std::io::Error::last_os_error()),
            );
        }
        let post_open_fd = unsafe { OwnedFd::from_raw_fd(post_open_raw) };
        let mut post_open_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(post_open_fd.as_raw_fd(), &mut post_open_st) } != 0 {
            return preview_unavail(
                ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                format!("post-open fstat failed: {}", std::io::Error::last_os_error()),
            );
        }
        if let Err(msg) = check_owner_private_regular_stat(&post_open_st, "state_db(post-open)") {
            return preview_unavail(ReadOnlyUnavailableReason::UnsafeNonRegularPath, msg);
        }
        if post_open_st.st_dev != pre_st.st_dev || post_open_st.st_ino != pre_st.st_ino {
            return preview_unavail(
                ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                "state_db pathname identity changed during preview open",
            );
        }

        if let Err(e) = conn.busy_timeout(Duration::from_millis(budget_ms)) {
            return map_preview_sqlite_err(e, budget_ms, header_is_wal);
        }
        if let Err(e) = conn.execute_batch("PRAGMA query_only = ON;") {
            return map_preview_sqlite_err(e, budget_ms, header_is_wal);
        }

        let (user_ver, existing_shards, existing_capsules) = {
            // Single explicit enclosing read transaction (`BEGIN DEFERRED`, auto-rolled back on drop)
            // anchored immediately by a schema read so all metadata/table queries observe one coherent snapshot.
            let tx = match conn.transaction_with_behavior(TransactionBehavior::Deferred) {
                Ok(t) => t,
                Err(e) => return map_preview_sqlite_err(e, budget_ms, header_is_wal),
            };
            if let Err(e) = tx.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0)) {
                return map_preview_sqlite_err(e, budget_ms, header_is_wal);
            }

            let encoding: String = match tx.query_row("PRAGMA encoding", [], |r| r.get(0)) {
                Ok(v) => v,
                Err(e) => return map_preview_sqlite_err(e, budget_ms, header_is_wal),
            };
            if !encoding.eq_ignore_ascii_case("UTF-8") {
                return preview_unavail(
                    ReadOnlyUnavailableReason::UnsupportedEncoding,
                    format!("PRAGMA encoding = '{encoding}' != 'UTF-8'"),
                );
            }

            let user_ver: i64 = match tx.query_row("PRAGMA user_version", [], |r| r.get(0)) {
                Ok(v) => v,
                Err(e) => return map_preview_sqlite_err(e, budget_ms, header_is_wal),
            };
            if !matches!(user_ver, 1..=5) {
                return preview_unavail(
                    ReadOnlyUnavailableReason::UnsupportedSchema,
                    format!("PRAGMA user_version = {user_ver} not in supported range 1..=5"),
                );
            }

            // Verify minimal required tables and columns exist without forcing schema migration.
            let mut shards_cols = HashSet::new();
            {
                let mut st = match tx.prepare("PRAGMA table_info(memory_shards)") {
                    Ok(s) => s,
                    Err(e) => return map_preview_sqlite_err(e, budget_ms, header_is_wal),
                };
                let mapped = match st.query_map([], |r| r.get::<_, String>(1)) {
                    Ok(m) => m,
                    Err(e) => return map_preview_sqlite_err(e, budget_ms, header_is_wal),
                };
                for row in mapped {
                    match row {
                        Ok(col) => {
                            shards_cols.insert(col);
                        }
                        Err(e) => return map_preview_sqlite_err(e, budget_ms, header_is_wal),
                    }
                }
            }
            if !shards_cols.contains("id") || !shards_cols.contains("store_key") {
                return preview_unavail(
                    ReadOnlyUnavailableReason::UnsupportedSchema,
                    "table 'memory_shards' missing required preview columns (id, store_key)",
                );
            }

            let mut cap_cols = HashSet::new();
            {
                let mut st = match tx.prepare("PRAGMA table_info(anchor_capsules)") {
                    Ok(s) => s,
                    Err(e) => return map_preview_sqlite_err(e, budget_ms, header_is_wal),
                };
                let mapped = match st.query_map([], |r| r.get::<_, String>(1)) {
                    Ok(m) => m,
                    Err(e) => return map_preview_sqlite_err(e, budget_ms, header_is_wal),
                };
                for row in mapped {
                    match row {
                        Ok(col) => {
                            cap_cols.insert(col);
                        }
                        Err(e) => return map_preview_sqlite_err(e, budget_ms, header_is_wal),
                    }
                }
            }
            if !cap_cols.contains("scope_key") {
                return preview_unavail(
                    ReadOnlyUnavailableReason::UnsupportedSchema,
                    "table 'anchor_capsules' missing required preview column (scope_key)",
                );
            }

            let mut existing_shards = HashMap::new();
            {
                let mut st = match tx.prepare("SELECT id, store_key FROM memory_shards") {
                    Ok(s) => s,
                    Err(e) => return map_preview_sqlite_err(e, budget_ms, header_is_wal),
                };
                let mapped = match st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
                    Ok(m) => m,
                    Err(e) => return map_preview_sqlite_err(e, budget_ms, header_is_wal),
                };
                for row in mapped {
                    match row {
                        Ok((id, sk)) => {
                            existing_shards.insert(id, sk);
                        }
                        Err(e) => return map_preview_sqlite_err(e, budget_ms, header_is_wal),
                    }
                }
            }

            between_queries_hook();

            let mut existing_capsules = HashSet::new();
            {
                let mut st = match tx.prepare("SELECT scope_key FROM anchor_capsules") {
                    Ok(s) => s,
                    Err(e) => return map_preview_sqlite_err(e, budget_ms, header_is_wal),
                };
                let mapped = match st.query_map([], |r| r.get::<_, String>(0)) {
                    Ok(m) => m,
                    Err(e) => return map_preview_sqlite_err(e, budget_ms, header_is_wal),
                };
                for row in mapped {
                    match row {
                        Ok(skey) => {
                            existing_capsules.insert(skey);
                        }
                        Err(e) => return map_preview_sqlite_err(e, budget_ms, header_is_wal),
                    }
                }
            }

            (user_ver, existing_shards, existing_capsules)
        };

        drop(conn);

        if used_immutable {
            // Best-effort quiescent stability check: verifies no concurrent writer modified file metadata,
            // header bytes (e.g., SQLite change counter), or created `-wal`/`-shm` sidecars during the
            // immutable=1 read. This is NOT universal immunity from concurrent filesystem races.
            let post_raw = unsafe {
                libc::openat(
                    parent_fd.as_raw_fd(),
                    leaf_c.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                )
            };
            if post_raw < 0 {
                return preview_unavail(
                    ReadOnlyUnavailableReason::BusyTimeout,
                    "state_db disappeared during immutable preview read",
                );
            }
            let post_fd = unsafe { OwnedFd::from_raw_fd(post_raw) };
            let mut post_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(post_fd.as_raw_fd(), &mut post_st) } != 0 {
                return preview_unavail(
                    ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                    format!("post-read fstat failed: {}", std::io::Error::last_os_error()),
                );
            }
            let mut post_hdr = [0u8; 100];
            let mut post_file = std::fs::File::from(post_fd);
            let mut post_filled = 0usize;
            while post_filled < 100 {
                match post_file.read(&mut post_hdr[post_filled..]) {
                    Ok(0) => break,
                    Ok(n) => post_filled += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        return preview_unavail(
                            ReadOnlyUnavailableReason::MalformedDatabase,
                            format!("failed reading post-preview SQLite header: {e}"),
                        );
                    }
                }
            }
            let wal_after = match check_wal_or_shm_sidecar(&parent_fd, file_name, b"-wal", "state_db-wal") {
                Ok(v) => v,
                Err((r, m)) => return preview_unavail(r, m),
            };
            let shm_after = match check_wal_or_shm_sidecar(&parent_fd, file_name, b"-shm", "state_db-shm") {
                Ok(v) => v,
                Err((r, m)) => return preview_unavail(r, m),
            };
            let main_changed = post_st.st_dev != pre_st.st_dev
                || post_st.st_ino != pre_st.st_ino
                || post_st.st_size != pre_st.st_size
                || post_st.st_mtime != pre_st.st_mtime
                || post_st.st_mtime_nsec != pre_st.st_mtime_nsec;
            let header_changed = post_filled < 100 || post_hdr != hdr;
            if main_changed || header_changed || wal_after.is_some() || shm_after.is_some() {
                continue;
            }
        }

        return MigrationPreviewState::Inspected(MigrationPreviewSnapshot {
            schema_version: user_ver,
            access_mode,
            snapshot_consistency,
            existing_shards,
            existing_capsules,
        });
    }

    preview_unavail(
        ReadOnlyUnavailableReason::BusyTimeout,
        "state_db changed concurrently during quiescent immutable preview read",
    )
}

#[cfg(not(unix))]
fn inspect_migration_preview_impl(_path: &Path, _budget: LockWaitBudget) -> MigrationPreviewState {
    MigrationPreviewState::Unavailable {
        reason: ReadOnlyUnavailableReason::UnsupportedPlatform,
        detail: "non-mutating coherent read-only migration preview inspection is unsupported on non-Unix platforms".to_string(),
    }
}

#[cfg(not(unix))]
fn open_readonly_impl(_path: &Path, _budget: LockWaitBudget, _allow_wal: bool) -> ReadOnlyStateOpen {
    unavailable(
        ReadOnlyUnavailableReason::UnsafeNonRegularPath,
        "read-only O_NOFOLLOW storage opening requires Unix",
    )
}

#[cfg(not(unix))]
fn open_for_budget_ledger_impl(_path: &Path, _budget: LockWaitBudget) -> Result<StateDb, StorageError> {
    Err(StorageError::UnsupportedPlatform(
        "budget ledger O_NOFOLLOW storage opening requires Unix".into(),
    ))
}

fn map_sqlite_open_err(err: rusqlite::Error, budget_ms: u64, is_wal_mode: bool) -> ReadOnlyStateOpen {
    match &err {
        rusqlite::Error::SqliteFailure(ffi, _)
            if ffi.code == rusqlite::ErrorCode::DatabaseBusy
                || ffi.code == rusqlite::ErrorCode::DatabaseLocked =>
        {
            unavailable(
                ReadOnlyUnavailableReason::BusyTimeout,
                format!("busy after {budget_ms} ms: {err}"),
            )
        }
        rusqlite::Error::SqliteFailure(ffi, _)
            if ffi.code == rusqlite::ErrorCode::NotADatabase
                || ffi.code == rusqlite::ErrorCode::DatabaseCorrupt =>
        {
            unavailable(ReadOnlyUnavailableReason::MalformedDatabase, err.to_string())
        }
        rusqlite::Error::SqliteFailure(ffi, _)
            if ffi.code == rusqlite::ErrorCode::OperationInterrupted =>
        {
            unavailable(
                ReadOnlyUnavailableReason::QueryWorkBudgetExceeded,
                err.to_string(),
            )
        }
        rusqlite::Error::SqliteFailure(ffi, _)
            if is_wal_mode
                && (ffi.code == rusqlite::ErrorCode::ReadOnly
                    || ffi.code == rusqlite::ErrorCode::CannotOpen) =>
        {
            unavailable(
                ReadOnlyUnavailableReason::WalRecoveryRequiresWriter,
                format!("WAL coordination requires writer recovery/SHM init: {err}"),
            )
        }
        _ => unavailable(ReadOnlyUnavailableReason::SqliteOpenFailed, err.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use tempfile::TempDir;

    fn snapshot_dir_names(dir: &Path) -> BTreeSet<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect()
    }

    fn private_tmp() -> (TempDir, std::path::PathBuf) {
        let tmp = TempDir::new().unwrap();
        let priv_dir = tmp.path().join("priv");
        priornoesis_core::paths::ensure_private_dir(&priv_dir).unwrap();
        (tmp, priv_dir)
    }

    fn create_rollback_delete_v3_db(path: &Path) {
        if let Some(p) = path.parent() {
            let _ = priornoesis_core::paths::ensure_private_dir(p);
        }
        let sdb = StateDb::open(path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute_batch("PRAGMA journal_mode = DELETE;")
            .unwrap();
        drop(sdb);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
    }

    #[test]
    fn l4_rc01_missing_db_returns_absent_creates_no_dir_or_files() {
        let (_tmp, priv_dir) = private_tmp();
        let nested_dir = priv_dir.join("absent_data_dir");
        let db_path = nested_dir.join("state.sqlite");
        assert!(!nested_dir.exists());

        let res = StateDb::open_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL);
        assert!(matches!(res, ReadOnlyStateOpen::Absent));
        assert!(!nested_dir.exists());
        assert!(!db_path.exists());
    }

    #[test]
    fn l4_rc01_closed_wal_without_sidecars_refuses_open_zero_files_created() {
        let (_tmp, priv_dir) = private_tmp();
        let db_path = priv_dir.join("state.sqlite");
        let sdb = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        drop(sdb);
        let _ = std::fs::remove_file(priv_dir.join("state.sqlite-wal"));
        let _ = std::fs::remove_file(priv_dir.join("state.sqlite-shm"));
        let before = snapshot_dir_names(&priv_dir);

        match StateDb::open_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL) {
            ReadOnlyStateOpen::Unavailable { reason, .. } => {
                assert_eq!(
                    reason,
                    ReadOnlyUnavailableReason::WalModeDeferredToL5ReadOnlyUnavailable
                );
            }
            other => panic!("expected WAL deferral unavailable, got {}", matches!(other, ReadOnlyStateOpen::Absent)),
        }
        assert_eq!(snapshot_dir_names(&priv_dir), before);
    }

    #[test]
    fn l4_rc01_active_wal_writable_dir_returns_unavailable_zero_shm_mutation() {
        let (_tmp, priv_dir) = private_tmp();
        let db_path = priv_dir.join("state.sqlite");
        let _active_writer = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let shm_path = priv_dir.join("state.sqlite-shm");
        let wal_path = priv_dir.join("state.sqlite-wal");
        let shm_before = std::fs::read(&shm_path).unwrap_or_default();
        let wal_before = std::fs::read(&wal_path).unwrap_or_default();
        let db_before = std::fs::read(&db_path).unwrap();

        match StateDb::open_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL) {
            ReadOnlyStateOpen::Unavailable { reason, .. } => {
                assert_eq!(
                    reason,
                    ReadOnlyUnavailableReason::WalModeDeferredToL5ReadOnlyUnavailable
                );
            }
            _ => panic!("expected WalModeDeferredToL5ReadOnlyUnavailable"),
        }
        assert_eq!(std::fs::read(&shm_path).unwrap_or_default(), shm_before);
        assert_eq!(std::fs::read(&wal_path).unwrap_or_default(), wal_before);
        assert_eq!(std::fs::read(&db_path).unwrap(), db_before);
    }

    #[test]
    fn l4_rc01_active_wal_with_sidecars_any_dir_returns_deferred_unavailable_zero_mutation() {
        let (_tmp, priv_dir) = private_tmp();
        let dir = priv_dir.join("ro_dir");
        priornoesis_core::paths::ensure_private_dir(&dir).unwrap();
        let db_path = dir.join("state.sqlite");
        let _active_writer = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();

        let shm_path = dir.join("state.sqlite-shm");
        let shm_before = std::fs::read(&shm_path).unwrap_or_default();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        }
        let open_res = StateDb::open_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        match open_res {
            ReadOnlyStateOpen::Unavailable { reason, detail } => {
                assert_eq!(
                    reason,
                    ReadOnlyUnavailableReason::WalModeDeferredToL5ReadOnlyUnavailable,
                    "detail: {detail}"
                );
            }
            _ => panic!("Regime B must NOT be activated in L4; expected deferral"),
        }
        assert_eq!(std::fs::read(&shm_path).unwrap_or_default(), shm_before);
    }

    #[test]
    fn l4_rc01_wal_deferred_before_open_immune_to_writer_close_race() {
        let (_tmp, priv_dir) = private_tmp();
        let db_path = priv_dir.join("state.sqlite");
        let writer = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        writer
            .conn()
            .execute_batch("CREATE TABLE IF NOT EXISTS t(x INT); INSERT INTO t VALUES (1);")
            .unwrap();
        drop(writer);
        let entries_before = snapshot_dir_names(&priv_dir);
        match StateDb::open_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL) {
            ReadOnlyStateOpen::Unavailable { reason, .. } => {
                assert_eq!(
                    reason,
                    ReadOnlyUnavailableReason::WalModeDeferredToL5ReadOnlyUnavailable
                );
            }
            _ => panic!("expected WAL deferral"),
        }
        assert_eq!(snapshot_dir_names(&priv_dir), entries_before);
    }

    #[test]
    fn l4_rc01_unsafe_path_parent_symlink_and_sidecar_fifo_replacement_rejected() {
        let (_tmp, priv_dir) = private_tmp();
        let real_dir = priv_dir.join("real");
        priornoesis_core::paths::ensure_private_dir(&real_dir).unwrap();
        let db_path = real_dir.join("state.sqlite");
        create_rollback_delete_v3_db(&db_path);

        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::fs::PermissionsExt;

            // 1. Parent symlink dir rejected
            let sym_dir = priv_dir.join("sym_dir");
            std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
            match StateDb::open_readonly(&sym_dir.join("state.sqlite"), LockWaitBudget::DEFAULT_RECALL)
            {
                ReadOnlyStateOpen::Unavailable { reason, .. } => {
                    assert_eq!(reason, ReadOnlyUnavailableReason::UnsafeNonRegularPath);
                }
                _ => panic!("expected UnsafeNonRegularPath on parent symlink"),
            }

            // 2. Non-zero -journal replaced by FIFO sidecar rejected without blocking
            let journal_path = real_dir.join("state.sqlite-journal");
            let j_c = CString::new(journal_path.as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(j_c.as_ptr(), 0o600) }, 0);
            match StateDb::open_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL) {
                ReadOnlyStateOpen::Unavailable { reason, .. } => {
                    assert_eq!(reason, ReadOnlyUnavailableReason::UnsafeNonRegularPath);
                }
                _ => panic!("expected UnsafeNonRegularPath on FIFO journal"),
            }
            let _ = std::fs::remove_file(&journal_path);

            // 3. World-readable db permissions rejected
            std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            match StateDb::open_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL) {
                ReadOnlyStateOpen::Unavailable { reason, .. } => {
                    assert_eq!(reason, ReadOnlyUnavailableReason::UnsafeNonRegularPath);
                }
                _ => panic!("expected UnsafeNonRegularPath on 0644 mode"),
            }
        }
    }

    #[test]
    fn l4_rc01_rollback_delete_mode_empty_opens_strict_non_mutating_and_refuses_hot_journal() {
        let (_tmp, priv_dir) = private_tmp();
        let db_path = priv_dir.join("state.sqlite");
        create_rollback_delete_v3_db(&db_path);
        let db_bytes_before = std::fs::read(&db_path).unwrap();

        let opened = match StateDb::open_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL) {
            ReadOnlyStateOpen::Opened(db) => db,
            ReadOnlyStateOpen::Unavailable { reason, detail } => {
                panic!("expected Opened, got Unavailable({reason:?}): {detail}")
            }
            ReadOnlyStateOpen::Absent => panic!("unexpected Absent"),
        };
        assert_eq!(
            opened.access_mode(),
            ReadOnlyAccessMode::RollbackJournalStrictNonMutating
        );
        let cnt: i64 = opened
            .conn()
            .query_row("SELECT COUNT(*) FROM memory_shards", [], |r| r.get(0))
            .unwrap();
        assert_eq!(cnt, 0);
        drop(opened);
        assert_eq!(std::fs::read(&db_path).unwrap(), db_bytes_before);

        // 0-byte regular `-journal` opens cleanly and mutates 0 bytes
        let j_path = priv_dir.join("state.sqlite-journal");
        std::fs::write(&j_path, b"").unwrap();
        let opened_empty_j = match StateDb::open_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL) {
            ReadOnlyStateOpen::Opened(db) => db,
            other => panic!(
                "expected 0-byte regular -journal to open cleanly, got absent={}",
                matches!(other, ReadOnlyStateOpen::Absent)
            ),
        };
        assert_eq!(
            opened_empty_j.access_mode(),
            ReadOnlyAccessMode::RollbackJournalStrictNonMutating
        );
        drop(opened_empty_j);
        assert_eq!(std::fs::read(&j_path).unwrap(), b"");

        // Non-zero hot -journal refuses read-only open
        std::fs::write(&j_path, b"hot-journal-bytes").unwrap();
        match StateDb::open_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL) {
            ReadOnlyStateOpen::Unavailable { reason, .. } => {
                assert_eq!(
                    reason,
                    ReadOnlyUnavailableReason::HotRollbackJournalPresentCannotRecoverReadOnly
                );
            }
            _ => panic!("expected HotRollbackJournalPresentCannotRecoverReadOnly"),
        }
    }

    #[test]
    fn l4_rc01_rollback_delete_mode_exclusive_writer_hits_busy_timeout() {
        let (_tmp, priv_dir) = private_tmp();
        let db_path = priv_dir.join("state.sqlite");
        create_rollback_delete_v3_db(&db_path);

        let writer = Connection::open(&db_path).unwrap();
        writer
            .execute_batch("PRAGMA journal_mode = DELETE; BEGIN EXCLUSIVE;")
            .unwrap();

        match StateDb::open_readonly(&db_path, LockWaitBudget::SilentHookMs(15)) {
            ReadOnlyStateOpen::Unavailable { reason, .. } => {
                assert_eq!(reason, ReadOnlyUnavailableReason::BusyTimeout);
            }
            _ => panic!("expected BusyTimeout while BEGIN EXCLUSIVE held"),
        }
        writer.execute_batch("ROLLBACK;").unwrap();
    }

    #[test]
    fn l4_final02_latched_deadline_blocks_subsequent_sql_between_statements() {
        let (_tmp, priv_dir) = private_tmp();
        let db_path = priv_dir.join("state.sqlite");
        create_rollback_delete_v3_db(&db_path);
        let ro = match StateDb::open_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL) {
            ReadOnlyStateOpen::Opened(d) => d,
            _ => panic!("expected opened"),
        };

        // Bare sqlite3_interrupt() while idle would allow a subsequent SELECT to succeed;
        // SqliteQueryWorkGuard latches `expired=true` + monotonic deadline and blocks new SQL.
        let guard = ro.arm_query_work_guard(Duration::from_millis(20));
        std::thread::sleep(Duration::from_millis(60));
        assert!(guard.is_expired());
        assert_eq!(guard.check_deadline(), Err(QueryWorkError::DeadlineExceeded));
        drop(guard);
    }

    #[test]
    fn l4_rc01_unsupported_schema_non_utf8_and_write_attempt_refused_without_migration() {
        let (_tmp, priv_dir) = private_tmp();

        // 1. Unsupported [0, 0] header bytes explicitly rejected per Owner Section 5 clarification
        let zero_hdr_db = priv_dir.join("zero_hdr.sqlite");
        create_rollback_delete_v3_db(&zero_hdr_db);
        let mut raw_bytes = std::fs::read(&zero_hdr_db).unwrap();
        raw_bytes[18] = 0;
        raw_bytes[19] = 0;
        std::fs::write(&zero_hdr_db, &raw_bytes).unwrap();
        match StateDb::open_readonly(&zero_hdr_db, LockWaitBudget::DEFAULT_RECALL) {
            ReadOnlyStateOpen::Unavailable { reason, .. } => {
                assert_eq!(reason, ReadOnlyUnavailableReason::UnsupportedJournalMode);
            }
            _ => panic!("expected [0, 0] header rejected as UnsupportedJournalMode"),
        }

        // 2. Non-UTF-8 (UTF-16) rejected without migration
        let utf16_db = priv_dir.join("utf16.sqlite");
        let c16 = Connection::open(&utf16_db).unwrap();
        c16.execute_batch("PRAGMA encoding = 'UTF-16le'; PRAGMA journal_mode = DELETE; PRAGMA user_version = 3; CREATE TABLE t(x INT);")
            .unwrap();
        drop(c16);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&utf16_db, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        match StateDb::open_readonly(&utf16_db, LockWaitBudget::DEFAULT_RECALL) {
            ReadOnlyStateOpen::Unavailable { reason, .. } => {
                assert_eq!(reason, ReadOnlyUnavailableReason::UnsupportedEncoding);
            }
            _ => panic!("expected UnsupportedEncoding"),
        }

        // 3. Unsupported user_version != 3 rejected WITHOUT migrating
        let ver_db = priv_dir.join("badver.sqlite");
        create_rollback_delete_v3_db(&ver_db);
        let cver = Connection::open(&ver_db).unwrap();
        cver.execute_batch("PRAGMA journal_mode = DELETE; PRAGMA user_version = 2;")
            .unwrap();
        drop(cver);
        match StateDb::open_readonly(&ver_db, LockWaitBudget::DEFAULT_RECALL) {
            ReadOnlyStateOpen::Unavailable { reason, .. } => {
                assert_eq!(reason, ReadOnlyUnavailableReason::UnsupportedSchema);
            }
            _ => panic!("expected UnsupportedSchema"),
        }
        let check_ver: i64 = Connection::open(&ver_db)
            .unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(check_ver, 2, "must never migrate schema on read-only open");

        // 4. Write attempt refused on opened ReadOnlyStateDb
        let ro_db = priv_dir.join("ro.sqlite");
        create_rollback_delete_v3_db(&ro_db);
        let ro = match StateDb::open_readonly(&ro_db, LockWaitBudget::DEFAULT_RECALL) {
            ReadOnlyStateOpen::Opened(d) => d,
            _ => panic!("expected opened"),
        };
        assert!(ro
            .conn()
            .execute("CREATE TABLE hacked(x INT)", [])
            .is_err());
    }

    #[test]
    fn l4_final02_query_work_guard_interrupts_stalled_query_without_new_features() {
        let (_tmp, priv_dir) = private_tmp();
        let db_path = priv_dir.join("state.sqlite");
        create_rollback_delete_v3_db(&db_path);
        let ro = match StateDb::open_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL) {
            ReadOnlyStateOpen::Opened(d) => d,
            _ => panic!("expected opened"),
        };

        let guard = ro.arm_query_work_guard(Duration::from_millis(30));
        let query_res: Result<i64, _> = ro.conn().query_row(
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 100000000) SELECT SUM(x) FROM cnt",
            [],
            |r| r.get(0),
        );
        match query_res {
            Err(rusqlite::Error::SqliteFailure(ffi, _)) => {
                assert_eq!(ffi.code, rusqlite::ErrorCode::OperationInterrupted);
            }
            other => panic!("expected OperationInterrupted, got {other:?}"),
        }
        assert!(guard.is_expired());
        assert_eq!(guard.check_deadline(), Err(QueryWorkError::DeadlineExceeded));
        drop(guard);
    }

    #[test]
    fn v3_to_v4_additive_upgrade_preserves_legacy_anchor_rows_and_readonly_accepts_v3_and_v4() {
        let (_tmp, priv_dir) = private_tmp();
        let db_path = priv_dir.join("legacy_v3.sqlite");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode = DELETE;
                 CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at REAL NOT NULL);
                 INSERT INTO schema_migrations (version, applied_at) VALUES (3, 100.0);
                 CREATE TABLE memory_shards (id TEXT PRIMARY KEY, store_key TEXT NOT NULL, kind TEXT NOT NULL, statement TEXT NOT NULL, scope TEXT NOT NULL, trust TEXT NOT NULL, status TEXT NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL);
                 CREATE TABLE memory_anchors (anchor_id TEXT PRIMARY KEY, shard_id TEXT NOT NULL, anchor_idx INTEGER NOT NULL, file_path TEXT NOT NULL);
                 CREATE TABLE memory_links (src_shard_id TEXT NOT NULL, dst_shard_id TEXT NOT NULL, link_type TEXT NOT NULL);
                 CREATE TABLE anchor_capsules (
                     scope_key TEXT PRIMARY KEY,
                     platform TEXT NOT NULL,
                     repo_root TEXT NOT NULL,
                     worktree_id TEXT NOT NULL,
                     branch TEXT,
                     task_id TEXT,
                     session_id TEXT,
                     role TEXT,
                     handoff INTEGER NOT NULL DEFAULT 0,
                     needs_reinject INTEGER NOT NULL DEFAULT 0,
                     revision INTEGER NOT NULL DEFAULT 1,
                     source_kind TEXT NOT NULL DEFAULT 'manual',
                     capsule_json TEXT NOT NULL,
                     rendered_markdown TEXT NOT NULL,
                     git_snapshot_json TEXT NOT NULL,
                     jev_audit_json TEXT NOT NULL DEFAULT '{}',
                     injected_sessions TEXT NOT NULL DEFAULT '[]',
                     saved_at REAL NOT NULL
                 );
                 INSERT INTO anchor_capsules (scope_key, platform, repo_root, worktree_id, branch, handoff, revision, capsule_json, rendered_markdown, git_snapshot_json, saved_at)
                 VALUES ('legacy_key_1', 'cli', '/tmp/r', '/tmp/r::main', 'main', 1, 2, '{}', 'old md', '{}', 1234.0);
                 PRAGMA user_version = 3;",
            )
            .unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(matches!(
            StateDb::open_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL),
            ReadOnlyStateOpen::Opened(_)
        ));

        let sdb = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let ver: i64 = sdb.conn().query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        assert_eq!(ver, 5);
        let (sk_kind, rev, rver, re_ep, md): (String, i64, i64, i64, String) = sdb
            .conn()
            .query_row(
                "SELECT scope_kind, revision, render_version, reinject_epoch, rendered_markdown FROM anchor_capsules WHERE scope_key = 'legacy_key_1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap();
        assert_eq!(sk_kind, "legacy_unresolved");
        assert_eq!(rev, 2);
        assert_eq!(rver, 1);
        assert_eq!(re_ep, 0);
        assert_eq!(md, "old md");

        let claims_tbl: i64 = sdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'anchor_handoff_claims'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(claims_tbl, 1);

        sdb.conn().execute_batch("PRAGMA journal_mode = DELETE;").unwrap();
        drop(sdb);
        assert!(matches!(
            StateDb::open_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL),
            ReadOnlyStateOpen::Opened(_)
        ));
    }

    #[test]
    fn migration_preview_absent_db_creates_no_dir_or_files() {
        let (_tmp, priv_dir) = private_tmp();
        let nested_dir = priv_dir.join("absent_mig_preview");
        let db_path = nested_dir.join("state.sqlite");
        let res = StateDb::inspect_migration_preview_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL);
        assert!(matches!(res, MigrationPreviewState::Absent));
        assert!(!nested_dir.exists());
        assert!(!db_path.exists());
    }

    #[test]
    fn migration_preview_closed_wal_v3_and_v5_zero_sidecar_or_byte_mutation() {
        let (_tmp, priv_dir) = private_tmp();
        let db_v3 = priv_dir.join("state_v3.sqlite");
        {
            let conn = Connection::open(&db_v3).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 CREATE TABLE memory_shards (id TEXT PRIMARY KEY, store_key TEXT NOT NULL);
                 INSERT INTO memory_shards (id, store_key) VALUES ('mem_dup_v3', 'unmapped::v1::repo_abc');
                 CREATE TABLE anchor_capsules (scope_key TEXT PRIMARY KEY);
                 INSERT INTO anchor_capsules (scope_key) VALUES ('anchor_dup_v3');
                 PRAGMA wal_checkpoint(TRUNCATE);
                 PRAGMA user_version = 3;",
            )
            .unwrap();
        }
        let _ = std::fs::remove_file(priv_dir.join("state_v3.sqlite-wal"));
        let _ = std::fs::remove_file(priv_dir.join("state_v3.sqlite-shm"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&db_v3, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let names_before = snapshot_dir_names(&priv_dir);
        let bytes_before = std::fs::read(&db_v3).unwrap();

        match StateDb::inspect_migration_preview_readonly(&db_v3, LockWaitBudget::DEFAULT_RECALL) {
            MigrationPreviewState::Inspected(snap) => {
                assert_eq!(snap.schema_version, 3);
                assert_eq!(snap.access_mode, "wal_quiescent_immutable_readonly");
                assert_eq!(snap.snapshot_consistency, "quiescent_immutable_best_effort");
                assert_eq!(
                    snap.existing_shards.get("mem_dup_v3").map(String::as_str),
                    Some("unmapped::v1::repo_abc")
                );
                assert!(snap.existing_capsules.contains("anchor_dup_v3"));
            }
            MigrationPreviewState::Unavailable { reason, detail } => {
                panic!("expected Inspected v3, got Unavailable {reason:?}: {detail}");
            }
            MigrationPreviewState::Absent => panic!("unexpected Absent"),
        }
        assert_eq!(snapshot_dir_names(&priv_dir), names_before);
        assert_eq!(std::fs::read(&db_v3).unwrap(), bytes_before);
    }

    #[test]
    fn migration_preview_active_wal_sees_uncheckpointed_and_orphan_wal_fails_closed() {
        let (_tmp, priv_dir) = private_tmp();
        let db_path = priv_dir.join("state_active.sqlite");
        let writer = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        writer
            .conn()
            .execute_batch(
                "PRAGMA wal_autocheckpoint = 0;
                 INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, created_at, updated_at)
                 VALUES ('mem_uncheckpointed', 'git::k', 'HIDDEN_INVARIANT', 'live wal row', 'repository', 'TENTATIVE', 'active', 1.0, 1.0);",
            )
            .unwrap();

        match StateDb::inspect_migration_preview_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL) {
            MigrationPreviewState::Inspected(snap) => {
                assert_eq!(snap.schema_version, 5);
                assert_eq!(snap.access_mode, "wal_coordinated_snapshot_readonly");
                assert_eq!(snap.snapshot_consistency, "sqlite_read_transaction_snapshot");
                assert!(snap.existing_shards.contains_key("mem_uncheckpointed"));
            }
            other => panic!(
                "expected Inspected active WAL, got {:?}",
                matches!(other, MigrationPreviewState::Absent)
            ),
        }

        // Simulate orphan non-empty -wal without -shm -> MUST fail closed before SQLite recovery.
        let orphan_dir = priv_dir.join("orphan_dir");
        priornoesis_core::paths::ensure_private_dir(&orphan_dir).unwrap();
        let orphan_db = orphan_dir.join("state.sqlite");
        let w2 = StateDb::open(&orphan_db, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        w2.conn()
            .execute_batch(
                "PRAGMA wal_autocheckpoint = 0;
                 INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, created_at, updated_at)
                 VALUES ('mem_orphan', 'git::k', 'HIDDEN_INVARIANT', 'orphan', 'repository', 'TENTATIVE', 'active', 1.0, 1.0);",
            )
            .unwrap();
        std::fs::copy(&orphan_db, orphan_dir.join("cp.sqlite")).unwrap();
        std::fs::copy(orphan_dir.join("state.sqlite-wal"), orphan_dir.join("cp.sqlite-wal")).unwrap();
        drop(w2);
        let test_db = orphan_dir.join("cp.sqlite");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&test_db, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::set_permissions(orphan_dir.join("cp.sqlite-wal"), std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(!orphan_dir.join("cp.sqlite-shm").exists());
        match StateDb::inspect_migration_preview_readonly(&test_db, LockWaitBudget::DEFAULT_RECALL) {
            MigrationPreviewState::Unavailable { reason, .. } => {
                assert_eq!(reason, ReadOnlyUnavailableReason::WalRecoveryRequiresWriter);
            }
            _ => panic!("expected WalRecoveryRequiresWriter"),
        }
        assert!(!orphan_dir.join("cp.sqlite-shm").exists());
    }

    #[test]
    fn migration_preview_accepts_v2_and_rejects_v99_schema() {
        let (_tmp, priv_dir) = private_tmp();
        let db_v2 = priv_dir.join("v2.sqlite");
        {
            let c = Connection::open(&db_v2).unwrap();
            c.execute_batch(
                "PRAGMA journal_mode = DELETE;
                 CREATE TABLE memory_shards (id TEXT PRIMARY KEY, store_key TEXT NOT NULL);
                 CREATE TABLE anchor_capsules (scope_key TEXT PRIMARY KEY);
                 PRAGMA user_version = 2;",
            )
            .unwrap();
        }
        let db_v99 = priv_dir.join("v99.sqlite");
        {
            let c = Connection::open(&db_v99).unwrap();
            c.execute_batch(
                "PRAGMA journal_mode = DELETE;
                 CREATE TABLE memory_shards (id TEXT PRIMARY KEY, store_key TEXT NOT NULL);
                 CREATE TABLE anchor_capsules (scope_key TEXT PRIMARY KEY);
                 PRAGMA user_version = 99;",
            )
            .unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&db_v2, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::set_permissions(&db_v99, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        match StateDb::inspect_migration_preview_readonly(&db_v2, LockWaitBudget::DEFAULT_RECALL) {
            MigrationPreviewState::Inspected(snap) => {
                assert_eq!(snap.schema_version, 2);
                assert_eq!(snap.access_mode, "rollback_journal_readonly");
                assert_eq!(snap.snapshot_consistency, "sqlite_read_transaction_snapshot");
            }
            _ => panic!("expected v2 Inspected"),
        }
        match StateDb::inspect_migration_preview_readonly(&db_v99, LockWaitBudget::DEFAULT_RECALL) {
            MigrationPreviewState::Unavailable { reason, .. } => {
                assert_eq!(reason, ReadOnlyUnavailableReason::UnsupportedSchema);
            }
            _ => panic!("expected v99 UnsupportedSchema"),
        }
    }

    #[test]
    fn migration_preview_active_wal_holds_coherent_snapshot_across_interleaved_commit() {
        let (_tmp, priv_dir) = private_tmp();
        let db_path = priv_dir.join("state_coherent_wal.sqlite");
        let writer = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        writer
            .conn()
            .execute_batch(
                "PRAGMA wal_autocheckpoint = 0;
                 INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, created_at, updated_at)
                 VALUES ('shard_t1', 'git::k', 'HIDDEN_INVARIANT', 't1 shard', 'repository', 'TENTATIVE', 'active', 1.0, 1.0);
                 INSERT INTO anchor_capsules (scope_key, platform, repo_root, worktree_id, capsule_json, rendered_markdown, git_snapshot_json, saved_at)
                 VALUES ('cap_t1', 'cli', '/tmp/r', '/tmp/r::main', '{}', 't1', '{}', 1.0);",
            )
            .unwrap();

        #[cfg(unix)]
        let snap1 = {
            let mut hooked = false;
            match inspect_migration_preview_with_hook(&db_path, LockWaitBudget::DEFAULT_RECALL, || {
                assert!(!hooked);
                hooked = true;
                writer
                    .conn()
                    .execute_batch(
                        "BEGIN IMMEDIATE;
                         INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, created_at, updated_at)
                         VALUES ('shard_t2', 'git::k', 'HIDDEN_INVARIANT', 't2 shard', 'repository', 'TENTATIVE', 'active', 2.0, 2.0);
                         INSERT INTO anchor_capsules (scope_key, platform, repo_root, worktree_id, capsule_json, rendered_markdown, git_snapshot_json, saved_at)
                         VALUES ('cap_t2', 'cli', '/tmp/r', '/tmp/r::main', '{}', 't2', '{}', 2.0);
                         COMMIT;",
                    )
                    .unwrap();
            }) {
                MigrationPreviewState::Inspected(s) => s,
                MigrationPreviewState::Unavailable { reason, detail } => {
                    panic!("expected coherent active WAL snapshot, got Unavailable({reason:?}): {detail}")
                }
                MigrationPreviewState::Absent => panic!("unexpected Absent"),
            }
        };

        assert_eq!(snap1.access_mode, "wal_coordinated_snapshot_readonly");
        assert_eq!(snap1.snapshot_consistency, "sqlite_read_transaction_snapshot");
        assert!(snap1.existing_shards.contains_key("shard_t1"));
        assert!(snap1.existing_capsules.contains("cap_t1"));
        assert!(!snap1.existing_shards.contains_key("shard_t2"));
        assert!(!snap1.existing_capsules.contains("cap_t2"));

        match StateDb::inspect_migration_preview_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL) {
            MigrationPreviewState::Inspected(snap2) => {
                assert!(snap2.existing_shards.contains_key("shard_t1"));
                assert!(snap2.existing_shards.contains_key("shard_t2"));
                assert!(snap2.existing_capsules.contains("cap_t1"));
                assert!(snap2.existing_capsules.contains("cap_t2"));
            }
            _ => panic!("expected post-commit snap2 to include both t1 and t2 coherently"),
        }
    }

    #[test]
    fn migration_preview_quiescent_immutable_detects_concurrent_writer_and_recovers_or_fails_closed() {
        let (_tmp, priv_dir) = private_tmp();

        // (a) Closed WAL transitions to active writer inside attempt-0 hook -> attempt-1 switches to wal_coordinated_snapshot_readonly.
        let db_a = priv_dir.join("state_quiescent_to_wal.sqlite");
        {
            let w = StateDb::open(&db_a, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
            w.conn()
                .execute_batch(
                    "INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, created_at, updated_at)
                     VALUES ('shard_init', 'git::k', 'HIDDEN_INVARIANT', 'init', 'repository', 'TENTATIVE', 'active', 1.0, 1.0);",
                )
                .unwrap();
        }
        assert!(!priv_dir.join("state_quiescent_to_wal.sqlite-wal").exists());
        assert!(!priv_dir.join("state_quiescent_to_wal.sqlite-shm").exists());

        #[cfg(unix)]
        {
            let mut active_writer: Option<StateDb> = None;
            let mut attempts = 0usize;
            let snap = match inspect_migration_preview_with_hook(&db_a, LockWaitBudget::DEFAULT_RECALL, || {
                attempts += 1;
                if attempts == 1 {
                    let w = StateDb::open(&db_a, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
                    w.conn()
                        .execute_batch(
                            "PRAGMA wal_autocheckpoint = 0;
                             INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, created_at, updated_at)
                             VALUES ('shard_live', 'git::k', 'HIDDEN_INVARIANT', 'live', 'repository', 'TENTATIVE', 'active', 2.0, 2.0);
                             INSERT INTO anchor_capsules (scope_key, platform, repo_root, worktree_id, capsule_json, rendered_markdown, git_snapshot_json, saved_at)
                             VALUES ('cap_live', 'cli', '/tmp/r', '/tmp/r::main', '{}', 'live', '{}', 2.0);",
                        )
                        .unwrap();
                    active_writer = Some(w);
                }
            }) {
                MigrationPreviewState::Inspected(s) => s,
                MigrationPreviewState::Unavailable { reason, detail } => {
                    panic!("expected recovery into coordinated WAL snapshot, got {reason:?}: {detail}")
                }
                MigrationPreviewState::Absent => panic!("unexpected Absent"),
            };
            assert_eq!(attempts, 2);
            assert_eq!(snap.access_mode, "wal_coordinated_snapshot_readonly");
            assert_eq!(snap.snapshot_consistency, "sqlite_read_transaction_snapshot");
            assert!(snap.existing_shards.contains_key("shard_init"));
            assert!(snap.existing_shards.contains_key("shard_live"));
            assert!(snap.existing_capsules.contains("cap_live"));
            drop(active_writer);
        }

        // (b) Repeated quiescent commit+close on BOTH attempt 0 and attempt 1 -> fails closed with BusyTimeout.
        let db_b = priv_dir.join("state_quiescent_unstable.sqlite");
        {
            let _w = StateDb::open(&db_b, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        }
        #[cfg(unix)]
        {
            let mut seq = 0usize;
            match inspect_migration_preview_with_hook(&db_b, LockWaitBudget::DEFAULT_RECALL, || {
                seq += 1;
                let w = StateDb::open(&db_b, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
                w.conn()
                    .execute(
                        "INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, created_at, updated_at)
                         VALUES (?1, 'git::k', 'HIDDEN_INVARIANT', 'churn', 'repository', 'TENTATIVE', 'active', 1.0, 1.0)",
                        params![format!("shard_churn_{seq}")],
                    )
                    .unwrap();
                drop(w);
            }) {
                MigrationPreviewState::Unavailable { reason, .. } => {
                    assert_eq!(reason, ReadOnlyUnavailableReason::BusyTimeout);
                }
                _ => panic!("expected BusyTimeout when persistent DB changes across both immutable attempts"),
            }
            assert_eq!(seq, 2);
        }
    }

    #[test]
    fn migration_preview_query_or_row_decode_error_fails_closed_never_empty() {
        let (_tmp, priv_dir) = private_tmp();

        // (a) Non-TEXT (BLOB) in memory_shards.store_key must fail closed as MalformedDatabase, NEVER empty Inspected!
        let db_blob_shard = priv_dir.join("blob_shard.sqlite");
        {
            let c = Connection::open(&db_blob_shard).unwrap();
            c.execute_batch(
                "PRAGMA journal_mode = DELETE;
                 CREATE TABLE memory_shards (id TEXT PRIMARY KEY, store_key BLOB NOT NULL);
                 INSERT INTO memory_shards (id, store_key) VALUES ('s1', X'DEADBEEF');
                 CREATE TABLE anchor_capsules (scope_key TEXT PRIMARY KEY);
                 PRAGMA user_version = 5;",
            )
            .unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&db_blob_shard, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        match StateDb::inspect_migration_preview_readonly(&db_blob_shard, LockWaitBudget::DEFAULT_RECALL) {
            MigrationPreviewState::Unavailable { reason, .. } => {
                assert_eq!(reason, ReadOnlyUnavailableReason::MalformedDatabase);
            }
            _ => panic!("expected MalformedDatabase on BLOB store_key"),
        }

        // (b) NULL in anchor_capsules.scope_key must fail closed as MalformedDatabase.
        let db_null_cap = priv_dir.join("null_cap.sqlite");
        {
            let c = Connection::open(&db_null_cap).unwrap();
            c.execute_batch(
                "PRAGMA journal_mode = DELETE;
                 CREATE TABLE memory_shards (id TEXT PRIMARY KEY, store_key TEXT NOT NULL);
                 CREATE TABLE anchor_capsules (scope_key TEXT);
                 INSERT INTO anchor_capsules (scope_key) VALUES (NULL);
                 PRAGMA user_version = 5;",
            )
            .unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&db_null_cap, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        match StateDb::inspect_migration_preview_readonly(&db_null_cap, LockWaitBudget::DEFAULT_RECALL) {
            MigrationPreviewState::Unavailable { reason, .. } => {
                assert_eq!(reason, ReadOnlyUnavailableReason::MalformedDatabase);
            }
            _ => panic!("expected MalformedDatabase on NULL scope_key"),
        }

        // (c) Missing memory_shards table fails closed with UnsupportedSchema.
        let db_missing_tbl = priv_dir.join("missing_tbl.sqlite");
        {
            let c = Connection::open(&db_missing_tbl).unwrap();
            c.execute_batch(
                "PRAGMA journal_mode = DELETE;
                 CREATE TABLE anchor_capsules (scope_key TEXT PRIMARY KEY);
                 PRAGMA user_version = 5;",
            )
            .unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&db_missing_tbl, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        match StateDb::inspect_migration_preview_readonly(&db_missing_tbl, LockWaitBudget::DEFAULT_RECALL) {
            MigrationPreviewState::Unavailable { reason, .. } => {
                assert_eq!(reason, ReadOnlyUnavailableReason::UnsupportedSchema);
            }
            _ => panic!("expected UnsupportedSchema on missing memory_shards table"),
        }

        // (d) 0-byte -wal WITH initialized -shm uses wal_coordinated_snapshot_readonly; 0-byte -wal WITHOUT -shm fails closed.
        let db_zero_wal = priv_dir.join("zero_wal_active.sqlite");
        let w = StateDb::open(&db_zero_wal, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        w.conn().execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
        assert_eq!(std::fs::metadata(priv_dir.join("zero_wal_active.sqlite-wal")).unwrap().len(), 0);
        assert!(std::fs::metadata(priv_dir.join("zero_wal_active.sqlite-shm")).unwrap().len() > 0);
        match StateDb::inspect_migration_preview_readonly(&db_zero_wal, LockWaitBudget::DEFAULT_RECALL) {
            MigrationPreviewState::Inspected(snap) => {
                assert_eq!(snap.access_mode, "wal_coordinated_snapshot_readonly");
                assert_eq!(snap.snapshot_consistency, "sqlite_read_transaction_snapshot");
            }
            _ => panic!("expected coordinated snapshot when 0-byte -wal and initialized -shm exist"),
        }
        drop(w);
        let zero_wal_path = priv_dir.join("zero_wal_active.sqlite-wal");
        std::fs::write(&zero_wal_path, b"").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&zero_wal_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let _ = std::fs::remove_file(priv_dir.join("zero_wal_active.sqlite-shm"));
        match StateDb::inspect_migration_preview_readonly(&db_zero_wal, LockWaitBudget::DEFAULT_RECALL) {
            MigrationPreviewState::Unavailable { reason, .. } => {
                assert_eq!(reason, ReadOnlyUnavailableReason::WalRecoveryRequiresWriter);
            }
            _ => panic!("expected WalRecoveryRequiresWriter when 0-byte -wal exists without -shm"),
        }
    }

    #[test]
    fn memory_05b_b1_b3_legacy_schema_upgrade_initializes_missing_namespace_revisions_atomically() {
        let (_tmp, priv_dir) = private_tmp();
        let db_path = priv_dir.join("legacy_v3.sqlite");
        let sk_missing = "git::/tmp/legacy_missing/.git";
        let sk_present = "git::/tmp/legacy_present/.git";
        {
            let c = Connection::open(&db_path).unwrap();
            c.execute_batch(
                "PRAGMA journal_mode = DELETE;
                 CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at REAL NOT NULL);
                 INSERT INTO schema_migrations VALUES (3, 100.0);
                 CREATE TABLE memory_store_revisions (store_key TEXT PRIMARY KEY, revision INTEGER NOT NULL DEFAULT 0, updated_at REAL NOT NULL);
                 INSERT INTO memory_store_revisions VALUES ('git::/tmp/legacy_present/.git', 7, 150.0);
                 CREATE TABLE memory_shards (
                     id TEXT PRIMARY KEY, store_key TEXT NOT NULL, kind TEXT NOT NULL, statement TEXT NOT NULL,
                     scope TEXT NOT NULL, trust TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active',
                     source_commit TEXT, recorded_branch TEXT, evidence_raw TEXT,
                     evidence_meta_json TEXT NOT NULL DEFAULT '{}', corroboration_count INTEGER NOT NULL DEFAULT 1,
                     version INTEGER NOT NULL DEFAULT 1, superseded_by TEXT,
                     created_at REAL NOT NULL, updated_at REAL NOT NULL
                 );
                 CREATE TABLE memory_anchors (
                     anchor_id TEXT PRIMARY KEY, shard_id TEXT NOT NULL, anchor_idx INTEGER NOT NULL,
                     file_path TEXT NOT NULL, symbol_name TEXT, canonical_key TEXT, signature_hash TEXT,
                     fp_v1_legacy TEXT, fp_v2_ast TEXT, last_state TEXT NOT NULL DEFAULT 'ANCHOR_UNCHANGED'
                 );
                 CREATE TABLE memory_links (
                     src_shard_id TEXT NOT NULL, dst_shard_id TEXT NOT NULL, link_type TEXT NOT NULL,
                     PRIMARY KEY (src_shard_id, dst_shard_id, link_type)
                 );
                 CREATE TABLE anchor_capsules (
                     scope_key TEXT PRIMARY KEY, platform TEXT NOT NULL, repo_root TEXT NOT NULL,
                     worktree_id TEXT NOT NULL, branch TEXT, task_id TEXT, session_id TEXT, role TEXT,
                     handoff INTEGER NOT NULL DEFAULT 0, needs_reinject INTEGER NOT NULL DEFAULT 0,
                     revision INTEGER NOT NULL DEFAULT 1, source_kind TEXT NOT NULL DEFAULT 'manual',
                     capsule_json TEXT NOT NULL, rendered_markdown TEXT NOT NULL, git_snapshot_json TEXT NOT NULL,
                     jev_audit_json TEXT NOT NULL DEFAULT '{}', injected_sessions TEXT NOT NULL DEFAULT '[]',
                     saved_at REAL NOT NULL
                 );
                 CREATE TABLE jev_budget_ledger (task_session_key TEXT PRIMARY KEY, requests_used INTEGER NOT NULL DEFAULT 0, input_tokens_used INTEGER NOT NULL DEFAULT 0, cost_nano_usd_used INTEGER NOT NULL DEFAULT 0, updated_at REAL NOT NULL);
                 CREATE TABLE jev_budget_reservations (reservation_id TEXT PRIMARY KEY, task_session_key TEXT NOT NULL, state TEXT NOT NULL, reserved_requests INTEGER NOT NULL, reserved_tokens INTEGER NOT NULL, reserved_nano_usd INTEGER NOT NULL, actual_nano_usd INTEGER, created_at REAL NOT NULL, expires_at REAL NOT NULL, settled_at REAL);
                 CREATE TABLE migration_runs (run_id TEXT PRIMARY KEY, source_version TEXT NOT NULL, backup_dir TEXT NOT NULL, status TEXT NOT NULL, summary_json TEXT NOT NULL, started_at REAL NOT NULL, finished_at REAL);
                 CREATE TABLE migration_items (run_id TEXT NOT NULL, item_type TEXT NOT NULL, item_id TEXT NOT NULL, operation TEXT NOT NULL, store_key TEXT, before_state_json TEXT, PRIMARY KEY (run_id, item_type, item_id));
                 INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json, corroboration_count, version, created_at, updated_at)
                 VALUES
                   ('sh_miss_act', 'git::/tmp/legacy_missing/.git', 'OWNER_PREFERENCE', 'Legacy active preference', 'repository', 'OWNER_CONFIRMED', 'active', 'legacy_user', '{}', 1, 1, 111.0, 111.0),
                   ('sh_miss_forg', 'git::/tmp/legacy_missing/.git', 'OWNER_PREFERENCE', 'Legacy forgotten preference', 'repository', 'TENTATIVE', 'forgotten', 'legacy_user', '{}', 1, 1, 112.0, 113.0),
                   ('sh_pres_act', 'git::/tmp/legacy_present/.git', 'OWNER_PREFERENCE', 'Legacy present rev shard', 'repository', 'EVIDENCE_VERIFIED', 'active', 'commit:abc', '{}', 2, 1, 120.0, 120.0);
                 PRAGMA user_version = 3;",
            )
            .unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        // B6: Read-only preview & coordinated reader before upgrade MUST NOT backfill or mutate DB bytes
        let raw_before = std::fs::read(&db_path).unwrap();
        assert!(matches!(
            StateDb::inspect_migration_preview_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL),
            MigrationPreviewState::Inspected(snap) if snap.schema_version == 3
        ));
        let ro_pre = match StateDb::open_coordinated_wal_reader(&db_path, LockWaitBudget::DEFAULT_RECALL) {
            ReadOnlyStateOpen::Opened(d) => d,
            _ => panic!("expected Opened on v3 DELETE DB"),
        };
        let row_cnt_pre: i64 = ro_pre
            .conn()
            .query_row("SELECT COUNT(*) FROM memory_store_revisions WHERE store_key = ?1", params![sk_missing], |r| r.get(0))
            .unwrap();
        assert_eq!(row_cnt_pre, 0);
        drop(ro_pre);
        assert_eq!(std::fs::read(&db_path).unwrap(), raw_before);

        // B1/B2: Authorized RW StateDb::open upgrades v3 -> v5 and backfills missing namespace revision=1
        // without altering existing revision=7 or historical shard statuses/trust/timestamps
        let db = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let ver_after: i64 = db.conn().query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        assert_eq!(ver_after, 5);
        let rev_missing: (i64, f64) = db
            .conn()
            .query_row(
                "SELECT revision, updated_at FROM memory_store_revisions WHERE store_key = ?1",
                params![sk_missing],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(rev_missing.0, 1);
        let rev_present: (i64, f64) = db
            .conn()
            .query_row(
                "SELECT revision, updated_at FROM memory_store_revisions WHERE store_key = ?1",
                params![sk_present],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(rev_present, (7, 150.0));
        let forg_status: (String, String, f64) = db
            .conn()
            .query_row(
                "SELECT status, trust, updated_at FROM memory_shards WHERE id = 'sh_miss_forg'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(forg_status, ("forgotten".to_string(), "TENTATIVE".to_string(), 113.0));
        drop(db);

        // B3: Second open on v5 is a no-op (revisions & timestamps unchanged)
        let db2 = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let rev_missing2: (i64, f64) = db2
            .conn()
            .query_row(
                "SELECT revision, updated_at FROM memory_store_revisions WHERE store_key = ?1",
                params![sk_missing],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(rev_missing2, rev_missing);
    }
}
