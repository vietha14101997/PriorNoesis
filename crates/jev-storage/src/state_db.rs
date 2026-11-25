use crate::{LockWaitBudget, StorageError};
use jev_core::now_unix_secs;
use rusqlite::{backup::Backup, params, Connection};
use std::path::Path;
use std::time::Duration;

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
    saved_at            REAL NOT NULL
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

impl StateDb {
    pub fn open(path: &Path, budget: LockWaitBudget) -> Result<Self, StorageError> {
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
                            {
                                use std::os::unix::fs::PermissionsExt;
                                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
                            }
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
        if user_ver >= 3 {
            return Ok(());
        }
        if user_ver == 0 {
            self.conn
                .execute_batch(STATE_SCHEMA_V1)
                .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        } else {
            if user_ver < 2 {
                self.conn
                    .execute_batch(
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
                    .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
            }
            if user_ver < 3 {
                self.conn
                    .execute_batch(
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
                    .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
            }
        }
        let current_ver: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get(0),
            )
            .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        if current_ver < 3 {
            self.conn
                .execute(
                    "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (3, ?1)",
                    params![now_unix_secs()],
                )
                .map_err(|e| StorageError::map_sqlite(e, self.budget_ms))?;
        }
        self.conn
            .execute_batch("PRAGMA user_version = 3;")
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

    /// Snapshot `state.sqlite` safely using SQLite Online Backup API (ADR-004).
    pub fn online_backup(&self, dest_path: &Path) -> Result<(), StorageError> {
        if let Some(parent) = dest_path.parent() {
            jev_core::paths::ensure_private_dir(parent)?;
        }
        let mut dst = Connection::open(dest_path)?;
        let backup = Backup::new(&self.conn, &mut dst)?;
        backup.run_to_completion(128, Duration::from_millis(10), None)?;
        Ok(())
    }

    /// Best-effort secure delete + WAL truncate + VACUUM for `jev memory purge --secure`.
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
}
