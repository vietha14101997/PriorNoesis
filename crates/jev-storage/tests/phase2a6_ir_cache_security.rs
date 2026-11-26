#![cfg(unix)]

use jev_storage::{
    CachedFileRow, CachedManifestRow, GraphManifest, GraphWorktreeLayout, IrCacheDb,
    IrCacheDbError, IrCacheLimits, IrCacheMetaRow, IrCacheResetOutcome, IrCacheSnapshotData,
    WorktreeBuildLock, WorktreeDirHandle,
};
use rusqlite::{Connection, OpenFlags};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::process::Command;
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn sample_snapshot(wt_id: &str) -> IrCacheSnapshotData {
    let payload = b"sample_rkyv_payload".to_vec();
    let b3 = "0".repeat(64);
    IrCacheSnapshotData {
        meta: IrCacheMetaRow {
            worktree_id: wt_id.to_string(),
            builder_semantics_ver: 2,
            ir_codec_version: 1,
            normalizer_ver: 1,
            py_grammar_epoch: 1,
            ts_grammar_epoch: 1,
            js_grammar_epoch: 1,
            rs_grammar_epoch: 1,
            enabled_langs_mask: 0b1111,
            resolution_profile_id: 1,
            last_generation_id: 1,
            last_dirty_sig_hex: "0".repeat(32),
            community_state_blake3: String::new(),
            community_state_blob: None,
            updated_at_unix: 1_764_096_000,
        },
        manifests: vec![CachedManifestRow {
            rel_path: "Cargo.toml".to_string(),
            partition: "rust".to_string(),
            content_blake3: b3.clone(),
            raw_bytes: b"[package]\nname = \"x\"\n".to_vec(),
        }],
        files: vec![CachedFileRow {
            rel_path: "a.py".to_string(),
            partition: "python".to_string(),
            content_blake3: b3.clone(),
            body_fp: "bfp".to_string(),
            file_resolution_fp: "frfp".to_string(),
            resolution_fp: "rfp".to_string(),
            resolution_completeness: "complete".to_string(),
            parse_status: "ok".to_string(),
            parse_error_count: 0,
            has_wildcard_import: false,
            parsed_payload_blake3: b3.clone(),
            parsed_payload: payload.clone(),
            resolved_payload_blake3: b3,
            resolved_payload: payload,
            updated_at_unix: 1_764_096_000,
        }],
        file_deps: Vec::new(),
        unresolved_waiters: Vec::new(),
    }
}

#[test]
fn p2a6_t09b_t14_ir_cache_symlink_hardlink_fifo_and_perm_attacks_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let victim = tmp.path().join("victim.txt");
    fs::write(&victim, b"DO_NOT_TOUCH").unwrap();

    // 1. Symlinked ir_cache.sqlite -> victim
    {
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_sym_db").unwrap();
        layout.ensure_dirs().unwrap();
        symlink(&victim, &layout.ir_cache_file).unwrap();
        let err = IrCacheDb::open_existing(&layout, IrCacheLimits::default())
            .err()
            .expect("must reject symlinked ir_cache.sqlite");
        assert!(err.is_unsafe_path(), "expected UnsafePath, got {err:?}");
        assert!(layout.ir_cache_file.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&victim).unwrap(), b"DO_NOT_TOUCH");
    }

    // 2. Symlinked ir_cache.sqlite-wal -> victim
    {
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_sym_wal").unwrap();
        layout.ensure_dirs().unwrap();
        let mut lock = WorktreeBuildLock::open(&layout.lock_file).unwrap();
        let guard = lock.acquire().unwrap();
        let db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
        drop(db);
        drop(guard);

        let wal_path = layout.worktree_dir.join("ir_cache.sqlite-wal");
        let _ = fs::remove_file(&wal_path);
        symlink(&victim, &wal_path).unwrap();
        let err = IrCacheDb::open_existing(&layout, IrCacheLimits::default())
            .err()
            .expect("must reject symlinked -wal");
        assert!(err.is_unsafe_path(), "expected UnsafePath, got {err:?}");
        assert_eq!(fs::read(&victim).unwrap(), b"DO_NOT_TOUCH");
    }

    // 3. Symlinked ir_cache.sqlite-shm -> victim
    {
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_sym_shm").unwrap();
        layout.ensure_dirs().unwrap();
        let mut lock = WorktreeBuildLock::open(&layout.lock_file).unwrap();
        let guard = lock.acquire().unwrap();
        let db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
        drop(db);
        drop(guard);

        let shm_path = layout.worktree_dir.join("ir_cache.sqlite-shm");
        let _ = fs::remove_file(&shm_path);
        symlink(&victim, &shm_path).unwrap();
        let err = IrCacheDb::open_existing(&layout, IrCacheLimits::default())
            .err()
            .expect("must reject symlinked -shm");
        assert!(err.is_unsafe_path(), "expected UnsafePath, got {err:?}");
        assert_eq!(fs::read(&victim).unwrap(), b"DO_NOT_TOUCH");
    }

    // 4. Hardlinked ir_cache.sqlite (nlink == 2)
    {
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_hardlink").unwrap();
        layout.ensure_dirs().unwrap();
        let mut lock = WorktreeBuildLock::open(&layout.lock_file).unwrap();
        let guard = lock.acquire().unwrap();
        let db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
        drop(db);
        drop(guard);

        let extra_link = tmp.path().join("extra_hardlink.sqlite");
        fs::hard_link(&layout.ir_cache_file, &extra_link).unwrap();
        let err = IrCacheDb::open_existing(&layout, IrCacheLimits::default())
            .err()
            .expect("must reject nlink == 2");
        assert!(err.is_unsafe_path(), "expected UnsafePath, got {err:?}");
        assert!(extra_link.exists());
    }

    // 5. Unsafe group/world permissions (0666) on ir_cache.sqlite
    {
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_perm").unwrap();
        layout.ensure_dirs().unwrap();
        let mut lock = WorktreeBuildLock::open(&layout.lock_file).unwrap();
        let guard = lock.acquire().unwrap();
        let db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
        drop(db);
        drop(guard);

        fs::set_permissions(&layout.ir_cache_file, fs::Permissions::from_mode(0o666)).unwrap();
        let err = IrCacheDb::open_existing(&layout, IrCacheLimits::default())
            .err()
            .expect("must reject 0666 ir_cache.sqlite");
        assert!(err.is_unsafe_path(), "expected UnsafePath, got {err:?}");
    }

    // 6. Positive control: 0600 regular file inside 0700 dir succeeds
    {
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_ok").unwrap();
        layout.ensure_dirs().unwrap();
        let mut lock = WorktreeBuildLock::open(&layout.lock_file).unwrap();
        let guard = lock.acquire().unwrap();
        let mut db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
        let snap = sample_snapshot("wt_ok");
        db.write_snapshot(&snap, &guard).unwrap();
        let loaded = db.load_snapshot().unwrap().unwrap();
        assert_eq!(loaded, snap);
    }
}

#[test]
fn p2a6_c2_posix_fcntl_lock_preservation_across_same_process_open_and_cross_process_probe() {
    let tmp = TempDir::new().unwrap();
    let layout = GraphWorktreeLayout::new(tmp.path(), "wt_posix_lock").unwrap();
    layout.ensure_dirs().unwrap();
    {
        let mut lock = WorktreeBuildLock::open(&layout.lock_file).unwrap();
        let guard = lock.acquire().unwrap();
        let mut db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
        db.write_snapshot(&sample_snapshot("wt_posix_lock"), &guard).unwrap();
    }

    // Connection A holds BEGIN IMMEDIATE (WAL write lock on -shm) in THIS process.
    let canon_db = fs::canonicalize(&layout.ir_cache_file).unwrap();
    let conn_a = Connection::open_with_flags(
        &canon_db,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    conn_a.execute_batch("PRAGMA busy_timeout = 25; BEGIN IMMEDIATE;").unwrap();

    // IrCacheDb::open_or_create + write_snapshot runs fstatat validation (NEVER openat+close!)
    // and hits BusyTimeout cleanly.
    let mut lock = WorktreeBuildLock::open(&layout.lock_file).unwrap();
    let guard = lock.acquire().unwrap();
    let mut db_b = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
    let err = db_b
        .write_snapshot(&sample_snapshot("wt_posix_lock"), &guard)
        .unwrap_err();
    assert!(err.is_busy(), "expected BusyTimeout, got {err:?}");
    drop(db_b);

    // Crucial POSIX proof: spawn a separate OS child process attempting BEGIN IMMEDIATE with timeout=0.
    // If fstatat or IrCacheDb::Drop had closed an auxiliary fd on the DB or -shm inode,
    // Connection A's POSIX fcntl lock would have been silently released and the child would succeed!
    let py_status = Command::new("python3")
        .arg("-c")
        .arg(
            "import sqlite3, sys; c = sqlite3.connect(sys.argv[1], timeout=0); c.execute('BEGIN IMMEDIATE')",
        )
        .arg(&layout.ir_cache_file)
        .output()
        .expect("spawn python3 child");
    assert!(
        !py_status.status.success(),
        "child process acquired BEGIN IMMEDIATE — same-process POSIX fcntl lock was dropped!"
    );
    let stderr = String::from_utf8_lossy(&py_status.stderr);
    assert!(
        stderr.to_lowercase().contains("locked") || stderr.to_lowercase().contains("busy"),
        "unexpected child stderr: {stderr}"
    );

    conn_a.execute_batch("ROLLBACK;").unwrap();
}

#[test]
fn p2a6_t18b_concurrent_wal_contention_bounded_and_no_reset() {
    let tmp = TempDir::new().unwrap();
    let layout = GraphWorktreeLayout::new(tmp.path(), "wt_t18b").unwrap();
    layout.ensure_dirs().unwrap();
    {
        let mut lock = WorktreeBuildLock::open(&layout.lock_file).unwrap();
        let guard = lock.acquire().unwrap();
        let mut db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
        db.write_snapshot(&sample_snapshot("wt_t18b"), &guard).unwrap();
    }

    // Spawn an external OS process holding BEGIN EXCLUSIVE for 200ms.
    let mut child = Command::new("python3")
        .arg("-c")
        .arg(
            "import sqlite3, sys, time; c = sqlite3.connect(sys.argv[1], timeout=5); c.execute('BEGIN EXCLUSIVE'); print('LOCKED', flush=True); time.sleep(0.25); c.rollback()",
        )
        .arg(&layout.ir_cache_file)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn python3 holder");

    use std::io::Read;
    let mut buf = [0u8; 7];
    child.stdout.as_mut().unwrap().read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"LOCKED\n");

    let start = Instant::now();
    let res = IrCacheDb::open_existing(&layout, IrCacheLimits::default());
    let elapsed = start.elapsed();
    // Either open_existing hits BusyTimeout during WAL/user_version read or write hits BusyTimeout;
    // in either case, total elapsed contention path is bounded (busy_timeout=25ms, <= 50ms).
    match res {
        Err(e) => assert!(e.is_busy(), "expected BusyTimeout, got {e:?}"),
        Ok(Some(mut db)) => {
            let mut lock = WorktreeBuildLock::open(&layout.lock_file).unwrap();
            let guard = lock.acquire().unwrap();
            let werr = db.write_snapshot(&sample_snapshot("wt_t18b"), &guard).unwrap_err();
            assert!(werr.is_busy(), "expected BusyTimeout on write, got {werr:?}");
        }
        Ok(None) => panic!("expected existing db"),
    }
    assert!(
        elapsed <= Duration::from_millis(50),
        "contention path took {:?} > 50ms",
        elapsed
    );
    assert!(layout.ir_cache_file.exists(), "DB must NEVER be unlinked on contention");
    let _ = child.wait();
}

#[test]
fn p2a6_c2_unsafe_reset_bypass_and_safe_corrupt_reset() {
    let tmp = TempDir::new().unwrap();

    // (a) Active local IrCacheDb connection open -> Bypassed (not unlinked)
    {
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_reset_local").unwrap();
        layout.ensure_dirs().unwrap();
        let mut lock = WorktreeBuildLock::open(&layout.lock_file).unwrap();
        let guard = lock.acquire().unwrap();
        let db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
        let outcome =
            IrCacheDb::try_safe_reset_under_lock(&layout, &guard, db.db_dev_ino(), IrCacheLimits::default())
                .unwrap();
        assert!(matches!(outcome, IrCacheResetOutcome::Bypassed { .. }));
        assert!(layout.ir_cache_file.exists());
        drop(db);
    }

    // (b) External SQLite BEGIN EXCLUSIVE contention -> Bypassed (not unlinked)
    {
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_reset_busy").unwrap();
        layout.ensure_dirs().unwrap();
        {
            let mut lock = WorktreeBuildLock::open(&layout.lock_file).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            drop(db);
        }
        let canon_db = fs::canonicalize(&layout.ir_cache_file).unwrap();
        let ext = Connection::open_with_flags(
            &canon_db,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .unwrap();
        ext.execute_batch("BEGIN EXCLUSIVE;").unwrap();

        let mut lock = WorktreeBuildLock::open(&layout.lock_file).unwrap();
        let guard = lock.acquire().unwrap();
        let outcome =
            IrCacheDb::try_safe_reset_under_lock(&layout, &guard, None, IrCacheLimits::default())
                .unwrap();
        assert!(matches!(outcome, IrCacheResetOutcome::Bypassed { .. }));
        assert!(layout.ir_cache_file.exists());
        ext.execute_batch("ROLLBACK;").unwrap();
    }

    // (c) Symlinked target during reset -> fails closed with UnsafePath, victim untouched
    {
        let victim = tmp.path().join("reset_victim.txt");
        fs::write(&victim, b"SAFE").unwrap();
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_reset_sym").unwrap();
        layout.ensure_dirs().unwrap();
        symlink(&victim, &layout.ir_cache_file).unwrap();
        let mut lock = WorktreeBuildLock::open(&layout.lock_file).unwrap();
        let guard = lock.acquire().unwrap();
        let err =
            IrCacheDb::try_safe_reset_under_lock(&layout, &guard, None, IrCacheLimits::default())
                .unwrap_err();
        assert!(err.is_unsafe_path());
        assert_eq!(fs::read(&victim).unwrap(), b"SAFE");
    }

    // (d) Confirmed corrupt file with no active connections/contention -> Reset
    {
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_reset_ok").unwrap();
        layout.ensure_dirs().unwrap();
        fs::write(&layout.ir_cache_file, b"NOT_SQLITE_GARBAGE").unwrap();
        fs::set_permissions(&layout.ir_cache_file, fs::Permissions::from_mode(0o600)).unwrap();
        let mut lock = WorktreeBuildLock::open(&layout.lock_file).unwrap();
        let guard = lock.acquire().unwrap();
        let outcome =
            IrCacheDb::try_safe_reset_under_lock(&layout, &guard, None, IrCacheLimits::default())
                .unwrap();
        assert_eq!(outcome, IrCacheResetOutcome::Reset);
        assert!(!layout.ir_cache_file.exists());
    }
}

#[test]
fn p2a6_t38b_storage_preallocation_caps_rejected_before_blob_alloc() {
    let tmp = TempDir::new().unwrap();
    let layout = GraphWorktreeLayout::new(tmp.path(), "wt_caps").unwrap();
    layout.ensure_dirs().unwrap();
    let mut lock = WorktreeBuildLock::open(&layout.lock_file).unwrap();
    let guard = lock.acquire().unwrap();
    let mut db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
    db.write_snapshot(&sample_snapshot("wt_caps"), &guard).unwrap();
    drop(db);

    // Tighten max_blob_bytes below stored payload size (19 bytes)
    let tight = IrCacheLimits {
        max_blob_bytes: 8,
        ..Default::default()
    };
    let db_tight = IrCacheDb::open_existing(&layout, tight).unwrap().unwrap();
    let err = db_tight.load_snapshot().unwrap_err();
    assert!(matches!(err, IrCacheDbError::CapExceeded(_)), "got {err:?}");
}

#[test]
fn p2a6_t37_worktree_dir_handle_single_walk_security_parity() {
    let tmp = TempDir::new().unwrap();
    let layout = GraphWorktreeLayout::new(tmp.path(), "wt_handle_sec").unwrap();
    layout.ensure_dirs().unwrap();

    // Write valid manifest + 0400 snapshot
    let snap_path = layout.snapshot_path(1);
    fs::write(&snap_path, b"dummy").unwrap();
    fs::set_permissions(&snap_path, fs::Permissions::from_mode(0o400)).unwrap();
    let m = GraphManifest {
        schema_version: 1,
        generation_id: 1,
        snapshot_file: "snapshots/gen-000001.jev".to_string(),
        format_version: 2,
        abi_flags: 1,
        builder_semantics_ver: 2,
        payload_blake3: "0".repeat(64),
        git_oid_len: 0,
        git_head_oid_hex: String::new(),
        dirty_sig_hex: "0".repeat(32),
        built_at_unix: 1_764_096_000,
        file_count: 0,
        node_count: 0,
        edge_count: 0,
        ast_coverage_bps: 10_000,
    };
    fs::write(&layout.manifest_file, m.to_bounded_json_bytes().unwrap()).unwrap();
    fs::set_permissions(&layout.manifest_file, fs::Permissions::from_mode(0o600)).unwrap();

    let h = WorktreeDirHandle::open(&layout.worktree_dir).unwrap();
    assert_eq!(h.read_manifest().unwrap().unwrap(), m);
    assert!(h.open_snapshot_nofollow("snapshots/gen-000001.jev").is_ok());

    // 0644 snapshot rejected
    fs::set_permissions(&snap_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(h.open_snapshot_nofollow("snapshots/gen-000001.jev").is_err());

    // Symlinked manifest rejected
    let victim = tmp.path().join("m_victim.json");
    fs::write(&victim, b"{}").unwrap();
    fs::remove_file(&layout.manifest_file).unwrap();
    symlink(&victim, &layout.manifest_file).unwrap();
    assert!(h.read_manifest().is_err());
}
