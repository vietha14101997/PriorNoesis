use priornoesis_storage::{
    LockWaitBudget, QueryWorkError, ReadOnlyAccessMode, ReadOnlyStateOpen,
    ReadOnlyUnavailableReason, StateDb,
};
use rusqlite::{params, Connection};
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;
use tempfile::TempDir;

fn private_dir() -> (TempDir, std::path::PathBuf) {
    let tmp = TempDir::new().unwrap();
    let priv_dir = tmp.path().join("priv");
    priornoesis_core::paths::ensure_private_dir(&priv_dir).unwrap();
    (tmp, priv_dir)
}

fn dir_names(dir: &Path) -> BTreeSet<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect()
}

fn seed_shard(sdb: &StateDb, id: &str, stmt: &str) {
    sdb.conn()
        .execute(
            "INSERT INTO memory_shards
             (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
              corroboration_count, version, created_at, updated_at)
             VALUES (?1, 'sk_wal', 'HIDDEN_INVARIANT', ?2, 'repository', 'TENTATIVE', 'active',
                     'user_explicit', '{}', 1, 1, 1700000000.0, 1700000000.0)",
            params![id, stmt],
        )
        .unwrap();
}

#[test]
fn l5_wal_case_a_existing_wal_with_active_writer_reads_snapshot_cleanly() {
    let (_tmp, priv_dir) = private_dir();
    let db_path = priv_dir.join("state.sqlite");
    let writer = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
    seed_shard(&writer, "mem_case_a1", "Active writer committed shard visible under WAL");

    let reader = match StateDb::open_coordinated_wal_reader(&db_path, LockWaitBudget::DEFAULT_RECALL)
    {
        ReadOnlyStateOpen::Opened(r) => r,
        ReadOnlyStateOpen::Unavailable { reason, detail } => {
            panic!("Case A expected Opened, got {reason:?}: {detail}")
        }
        ReadOnlyStateOpen::Absent => panic!("Case A unexpected Absent"),
    };
    assert_eq!(
        reader.access_mode(),
        ReadOnlyAccessMode::WalCoordinatedSnapshotReadOnly
    );
    let tx = reader.conn().unchecked_transaction().unwrap();
    let stmt: String = tx
        .query_row(
            "SELECT statement FROM memory_shards WHERE id = 'mem_case_a1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(stmt.contains("Active writer"));
    drop(tx);
    drop(reader);

    // Writer remains completely unblocked after reader query drops
    seed_shard(&writer, "mem_case_a2", "Writer writes freely after reader snapshot ends");
}

#[test]
fn l5_wal_case_b_checkpointed_wal_without_sidecars_opens_strict_readonly() {
    let (_tmp, priv_dir) = private_dir();
    let db_path = priv_dir.join("state.sqlite");
    {
        let writer = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        seed_shard(&writer, "mem_case_b1", "Checkpointed WAL shard persists cleanly");
        writer
            .conn()
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }
    let _ = std::fs::remove_file(priv_dir.join("state.sqlite-wal"));
    let _ = std::fs::remove_file(priv_dir.join("state.sqlite-shm"));
    assert!(!priv_dir.join("state.sqlite-wal").exists());
    assert!(!priv_dir.join("state.sqlite-shm").exists());

    let reader = match StateDb::open_coordinated_wal_reader(&db_path, LockWaitBudget::DEFAULT_RECALL)
    {
        ReadOnlyStateOpen::Opened(r) => r,
        ReadOnlyStateOpen::Unavailable { reason, detail } => {
            panic!("Case B expected Opened, got {reason:?}: {detail}")
        }
        ReadOnlyStateOpen::Absent => panic!("Case B unexpected Absent"),
    };
    assert_eq!(
        reader.access_mode(),
        ReadOnlyAccessMode::WalCoordinatedSnapshotReadOnly
    );
    let cnt: i64 = reader
        .conn()
        .query_row("SELECT COUNT(*) FROM memory_shards", [], |r| r.get(0))
        .unwrap();
    assert_eq!(cnt, 1);
    assert!(reader
        .conn()
        .execute("DELETE FROM memory_shards WHERE id = 'mem_case_b1'", [])
        .is_err());
}

#[test]
fn l5_wal_case_c_orphan_nonempty_wal_without_shm_requires_writer() {
    let (_tmp, priv_dir) = private_dir();
    let db_path = priv_dir.join("state.sqlite");
    {
        let writer = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        seed_shard(&writer, "mem_case_c1", "Uncheckpointed frame kept in wal sidecar");
    }
    let wal_path = priv_dir.join("state.sqlite-wal");
    let shm_path = priv_dir.join("state.sqlite-shm");
    if !wal_path.exists() || std::fs::metadata(&wal_path).unwrap().len() == 0 {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute_batch("PRAGMA journal_mode = WAL; INSERT INTO memory_store_revisions VALUES ('k', 9, 1.0);")
            .unwrap();
        std::mem::forget(raw);
    }
    let _ = std::fs::remove_file(&shm_path);
    let wal_before = std::fs::read(&wal_path).unwrap();
    assert!(!wal_before.is_empty(), "test precondition requires non-empty -wal");
    let db_before = std::fs::read(&db_path).unwrap();

    match StateDb::open_coordinated_wal_reader(&db_path, LockWaitBudget::DEFAULT_RECALL) {
        ReadOnlyStateOpen::Unavailable { reason, .. } => {
            assert_eq!(reason, ReadOnlyUnavailableReason::WalRecoveryRequiresWriter);
        }
        ReadOnlyStateOpen::Opened(_) => panic!("Case C must NEVER recover uncheckpointed -wal"),
        ReadOnlyStateOpen::Absent => panic!("Case C unexpected Absent"),
    }
    assert!(!shm_path.exists());
    assert_eq!(std::fs::read(&wal_path).unwrap(), wal_before);
    assert_eq!(std::fs::read(&db_path).unwrap(), db_before);
}

#[test]
fn l5_wal_case_d_concurrent_committed_writer_updates_preserve_snapshot_isolation() {
    let (_tmp, priv_dir) = private_dir();
    let db_path = priv_dir.join("state.sqlite");
    let writer = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
    seed_shard(&writer, "mem_case_d1", "Initial row before snapshot begins");

    let reader = match StateDb::open_coordinated_wal_reader(&db_path, LockWaitBudget::DEFAULT_RECALL)
    {
        ReadOnlyStateOpen::Opened(r) => r,
        other => panic!(
            "Case D expected Opened, got absent={}",
            matches!(other, ReadOnlyStateOpen::Absent)
        ),
    };
    let tx1 = reader.conn().unchecked_transaction().unwrap();
    let count_tx1_before: i64 = tx1
        .query_row("SELECT COUNT(*) FROM memory_shards", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count_tx1_before, 1);

    // Concurrent writer commits while TX1 snapshot is open
    seed_shard(&writer, "mem_case_d2", "Second row committed during reader snapshot");
    let count_tx1_still: i64 = tx1
        .query_row("SELECT COUNT(*) FROM memory_shards", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count_tx1_still, 1, "BEGIN DEFERRED snapshot must remain isolated");
    drop(tx1);

    let tx2 = reader.conn().unchecked_transaction().unwrap();
    let count_tx2: i64 = tx2
        .query_row("SELECT COUNT(*) FROM memory_shards", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count_tx2, 2, "fresh snapshot observes newly committed writer row");
}

#[test]
fn l5_wal_case_e_missing_db_returns_absent_creates_no_files() {
    let (_tmp, priv_dir) = private_dir();
    let absent_dir = priv_dir.join("never_created");
    let db_path = absent_dir.join("state.sqlite");
    assert!(matches!(
        StateDb::open_coordinated_wal_reader(&db_path, LockWaitBudget::DEFAULT_RECALL),
        ReadOnlyStateOpen::Absent
    ));
    assert!(!absent_dir.exists());

    let empty_dir = priv_dir.join("empty");
    priornoesis_core::paths::ensure_private_dir(&empty_dir).unwrap();
    let before = dir_names(&empty_dir);
    assert!(matches!(
        StateDb::open_coordinated_wal_reader(
            &empty_dir.join("state.sqlite"),
            LockWaitBudget::DEFAULT_RECALL
        ),
        ReadOnlyStateOpen::Absent
    ));
    assert_eq!(dir_names(&empty_dir), before);
}

#[test]
fn l5_wal_case_f_unsafe_paths_perms_and_unwritable_dir_fail_closed() {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;

        let (_tmp, priv_dir) = private_dir();
        let real_dir = priv_dir.join("real");
        priornoesis_core::paths::ensure_private_dir(&real_dir).unwrap();
        let db_path = real_dir.join("state.sqlite");
        {
            let w = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
            seed_shard(&w, "mem_case_f1", "Owner-private WAL store for security checks");
            w.conn().execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
        }

        // 1. Symlink parent dir rejected
        let sym_dir = priv_dir.join("sym_parent");
        std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
        assert!(matches!(
            StateDb::open_coordinated_wal_reader(
                &sym_dir.join("state.sqlite"),
                LockWaitBudget::DEFAULT_RECALL
            ),
            ReadOnlyStateOpen::Unavailable {
                reason: ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                ..
            }
        ));

        // 2. FIFO sidecar (-wal) rejected without blocking
        let wal_p = real_dir.join("state.sqlite-wal");
        let _ = std::fs::remove_file(&wal_p);
        let wal_c = CString::new(wal_p.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(wal_c.as_ptr(), 0o600) }, 0);
        assert!(matches!(
            StateDb::open_coordinated_wal_reader(&db_path, LockWaitBudget::DEFAULT_RECALL),
            ReadOnlyStateOpen::Unavailable {
                reason: ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                ..
            }
        ));
        let _ = std::fs::remove_file(&wal_p);

        // 3. Hardlink nlink > 1 rejected
        let hard = real_dir.join("hardlink.sqlite");
        std::fs::hard_link(&db_path, &hard).unwrap();
        assert!(matches!(
            StateDb::open_coordinated_wal_reader(&db_path, LockWaitBudget::DEFAULT_RECALL),
            ReadOnlyStateOpen::Unavailable {
                reason: ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                ..
            }
        ));
        let _ = std::fs::remove_file(&hard);

        // 4. 0644 world-readable db file rejected
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            StateDb::open_coordinated_wal_reader(&db_path, LockWaitBudget::DEFAULT_RECALL),
            ReadOnlyStateOpen::Unavailable {
                reason: ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                ..
            }
        ));
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        // 4b. 0755 parent directory rejected
        std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            StateDb::open_coordinated_wal_reader(&db_path, LockWaitBudget::DEFAULT_RECALL),
            ReadOnlyStateOpen::Unavailable {
                reason: ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                ..
            }
        ));
        std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        // 4c. Symlink -wal sidecar rejected
        let wal_p = real_dir.join("state.sqlite-wal");
        let _ = std::fs::remove_file(&wal_p);
        let dummy_target = real_dir.join("dummy_wal_target");
        std::fs::write(&dummy_target, b"dummy").unwrap();
        std::os::unix::fs::symlink(&dummy_target, &wal_p).unwrap();
        assert!(matches!(
            StateDb::open_coordinated_wal_reader(&db_path, LockWaitBudget::DEFAULT_RECALL),
            ReadOnlyStateOpen::Unavailable {
                reason: ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                ..
            }
        ));
        let _ = std::fs::remove_file(&wal_p);
        let _ = std::fs::remove_file(&dummy_target);

        // 4d. Group/world-readable 0644 -wal sidecar rejected
        {
            let _w = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
            seed_shard(&_w, "mem_case_f_perm", "Check 0644 sidecar failure");
            std::fs::set_permissions(&wal_p, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                StateDb::open_coordinated_wal_reader(&db_path, LockWaitBudget::DEFAULT_RECALL),
                ReadOnlyStateOpen::Unavailable {
                    reason: ReadOnlyUnavailableReason::UnsafeNonRegularPath,
                    ..
                }
            ));
            std::fs::set_permissions(&wal_p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let w_clean = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        w_clean.conn().execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
        drop(w_clean);

        // 5. 0500 read-only dir needing SHM creation refused
        let _ = std::fs::remove_file(real_dir.join("state.sqlite-shm"));
        std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let ro_res = StateDb::open_coordinated_wal_reader(&db_path, LockWaitBudget::DEFAULT_RECALL);
        std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(
            ro_res,
            ReadOnlyStateOpen::Unavailable {
                reason: ReadOnlyUnavailableReason::WalRecoveryRequiresWriter,
                ..
            }
        ));
    }
}

#[test]
fn l5_wal_case_g_busy_work_guard_corrupt_header_and_schema_mismatch() {
    let (_tmp, priv_dir) = private_dir();

    // 1. Busy timeout while exclusive lock held (PRAGMA locking_mode = EXCLUSIVE blocks WAL readers)
    let db_busy = priv_dir.join("busy.sqlite");
    let _w = StateDb::open(&db_busy, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
    drop(_w);
    let locker = Connection::open(&db_busy).unwrap();
    locker
        .execute_batch(
            "PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE; INSERT OR REPLACE INTO memory_store_revisions VALUES ('k_busy', 1, 1.0);",
        )
        .unwrap();
    assert!(matches!(
        StateDb::open_coordinated_wal_reader(&db_busy, LockWaitBudget::SilentHookMs(15)),
        ReadOnlyStateOpen::Unavailable {
            reason: ReadOnlyUnavailableReason::BusyTimeout,
            ..
        }
    ));
    locker.execute_batch("ROLLBACK; PRAGMA locking_mode = NORMAL;").unwrap();
    drop(locker);

    // 2. QueryWorkGuard interrupts stalled query under WAL coordinated reader
    let reader = match StateDb::open_coordinated_wal_reader(&db_busy, LockWaitBudget::DEFAULT_RECALL)
    {
        ReadOnlyStateOpen::Opened(r) => r,
        other => panic!(
            "expected Opened, got absent={}",
            matches!(other, ReadOnlyStateOpen::Absent)
        ),
    };
    let guard = reader.arm_query_work_guard(Duration::from_millis(25));
    let qres: Result<i64, _> = reader.conn().query_row(
        "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 100000000) SELECT SUM(x) FROM cnt",
        [],
        |r| r.get(0),
    );
    assert!(qres.is_err());
    assert!(guard.is_expired());
    assert_eq!(guard.check_deadline(), Err(QueryWorkError::DeadlineExceeded));
    drop(guard);
    drop(reader);

    // 3. Corrupt header
    let corrupt_p = priv_dir.join("corrupt.sqlite");
    std::fs::write(&corrupt_p, vec![b'X'; 4096]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&corrupt_p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(matches!(
        StateDb::open_coordinated_wal_reader(&corrupt_p, LockWaitBudget::DEFAULT_RECALL),
        ReadOnlyStateOpen::Unavailable {
            reason: ReadOnlyUnavailableReason::MalformedDatabase,
            ..
        }
    ));

    // 4. Schema mismatch user_version != 3 refuses without migration
    let badver_p = priv_dir.join("badver.sqlite");
    {
        let c = Connection::open(&badver_p).unwrap();
        c.execute_batch("PRAGMA journal_mode = WAL; PRAGMA user_version = 2;")
            .unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&badver_p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(matches!(
        StateDb::open_coordinated_wal_reader(&badver_p, LockWaitBudget::DEFAULT_RECALL),
        ReadOnlyStateOpen::Unavailable {
            reason: ReadOnlyUnavailableReason::UnsupportedSchema,
            ..
        }
    ));
    let ver_after: i64 = Connection::open(&badver_p)
        .unwrap()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ver_after, 2);
}

#[test]
fn l5_wal_case_h_rollback_reader_preservation_and_zero_durable_writes() {
    let (_tmp, priv_dir) = private_dir();
    let db_path = priv_dir.join("del.sqlite");
    {
        let s = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        s.conn().execute_batch("PRAGMA journal_mode = DELETE;").unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let before = std::fs::read(&db_path).unwrap();

    let ro_l4 = match StateDb::open_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL) {
        ReadOnlyStateOpen::Opened(d) => d,
        _ => panic!("L4 open_readonly must still accept [1,1] DELETE mode"),
    };
    assert_eq!(
        ro_l4.access_mode(),
        ReadOnlyAccessMode::RollbackJournalStrictNonMutating
    );
    drop(ro_l4);

    let ro_l5 = match StateDb::open_coordinated_wal_reader(&db_path, LockWaitBudget::DEFAULT_RECALL)
    {
        ReadOnlyStateOpen::Opened(d) => d,
        _ => panic!("L5 coordinated reader must cleanly handle [1,1] DELETE mode"),
    };
    assert_eq!(
        ro_l5.access_mode(),
        ReadOnlyAccessMode::RollbackJournalStrictNonMutating
    );
    drop(ro_l5);
    assert!(!priv_dir.join("del.sqlite-wal").exists());
    assert_eq!(std::fs::read(&db_path).unwrap(), before);
}
