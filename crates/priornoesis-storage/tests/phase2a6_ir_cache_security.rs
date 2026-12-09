#![cfg(unix)]

use priornoesis_storage::{
    CachedFileRow, CachedManifestRow, GraphManifest, GraphWorktreeLayout, IrCacheDb,
    IrCacheDbError, IrCacheLimits, IrCacheMetaRow, IrCacheResetOutcome, IrCacheSnapshotData,
    WorktreeCacheBuildLock, WorktreeDirHandle,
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
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        symlink(&victim, &layout.ir_cache_file).unwrap();
        let err = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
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
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        let db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
        drop(db);

        let wal_path = layout.worktree_dir.join("ir_cache.sqlite-wal");
        let _ = fs::remove_file(&wal_path);
        symlink(&victim, &wal_path).unwrap();
        let err = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
            .err()
            .expect("must reject symlinked -wal");
        assert!(err.is_unsafe_path(), "expected UnsafePath, got {err:?}");
        assert_eq!(fs::read(&victim).unwrap(), b"DO_NOT_TOUCH");
    }

    // 3. Symlinked ir_cache.sqlite-shm -> victim
    {
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_sym_shm").unwrap();
        layout.ensure_dirs().unwrap();
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        let db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
        drop(db);

        let shm_path = layout.worktree_dir.join("ir_cache.sqlite-shm");
        let _ = fs::remove_file(&shm_path);
        symlink(&victim, &shm_path).unwrap();
        let err = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
            .err()
            .expect("must reject symlinked -shm");
        assert!(err.is_unsafe_path(), "expected UnsafePath, got {err:?}");
        assert_eq!(fs::read(&victim).unwrap(), b"DO_NOT_TOUCH");
    }

    // 4. Hardlinked ir_cache.sqlite (nlink == 2)
    {
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_hardlink").unwrap();
        layout.ensure_dirs().unwrap();
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        let db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
        drop(db);

        let extra_link = tmp.path().join("extra_hardlink.sqlite");
        fs::hard_link(&layout.ir_cache_file, &extra_link).unwrap();
        let err = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
            .err()
            .expect("must reject nlink == 2");
        assert!(err.is_unsafe_path(), "expected UnsafePath, got {err:?}");
        assert!(extra_link.exists());
    }

    // 5. Unsafe group/world permissions (0666) on ir_cache.sqlite
    {
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_perm").unwrap();
        layout.ensure_dirs().unwrap();
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        let db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
        drop(db);

        fs::set_permissions(&layout.ir_cache_file, fs::Permissions::from_mode(0o666)).unwrap();
        let err = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
            .err()
            .expect("must reject 0666 ir_cache.sqlite");
        assert!(err.is_unsafe_path(), "expected UnsafePath, got {err:?}");
    }

    // 6. Positive control: 0600 regular file inside 0700 dir succeeds
    {
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_ok").unwrap();
        layout.ensure_dirs().unwrap();
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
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
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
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
    let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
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
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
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

    let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
    let guard = lock.acquire().unwrap();
    let start = Instant::now();
    let res = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard);
    let elapsed = start.elapsed();
    // Either open_existing hits BusyTimeout during WAL/user_version read or write hits BusyTimeout;
    // in either case, total elapsed contention path is bounded (busy_timeout=25ms, <= 50ms).
    match res {
        Err(e) => assert!(e.is_busy(), "expected BusyTimeout, got {e:?}"),
        Ok(Some(mut db)) => {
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
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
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
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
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

        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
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
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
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
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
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
    let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
    let guard = lock.acquire().unwrap();
    let mut db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
    db.write_snapshot(&sample_snapshot("wt_caps"), &guard).unwrap();
    drop(db);

    // Tighten max_blob_bytes below stored payload size (19 bytes)
    let tight = IrCacheLimits {
        max_blob_bytes: 8,
        ..Default::default()
    };
    let db_tight = IrCacheDb::open_existing(&layout, tight, &guard).unwrap().unwrap();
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

#[test]
fn p2a6_c1_wrong_worktree_guard_rejected_across_all_lifecycle_ops() {
    let tmp = TempDir::new().unwrap();
    let layout_a = GraphWorktreeLayout::new(tmp.path(), "wt_guard_a").unwrap();
    let layout_b = GraphWorktreeLayout::new(tmp.path(), "wt_guard_b").unwrap();
    layout_a.ensure_dirs().unwrap();
    layout_b.ensure_dirs().unwrap();

    // Seed worktree B with a valid snapshot under B's own guard.
    let db_b_ino = {
        let mut lock_b = WorktreeCacheBuildLock::open(&layout_b).unwrap();
        let guard_b = lock_b.acquire().unwrap();
        let mut db_b = IrCacheDb::open_or_create(&layout_b, IrCacheLimits::default(), &guard_b).unwrap();
        db_b.write_snapshot(&sample_snapshot("wt_guard_b"), &guard_b).unwrap();
        db_b.db_dev_ino()
    };

    // Acquire guard from worktree A and pass it to worktree B operations.
    let mut lock_a = WorktreeCacheBuildLock::open(&layout_a).unwrap();
    let guard_a = lock_a.acquire().unwrap();

    let err_open_ex = IrCacheDb::open_existing(&layout_b, IrCacheLimits::default(), &guard_a)
        .err()
        .expect("open_existing must reject wrong-worktree guard");
    assert!(err_open_ex.is_unsafe_path(), "got {err_open_ex:?}");

    let err_open_cr = IrCacheDb::open_or_create(&layout_b, IrCacheLimits::default(), &guard_a)
        .err()
        .expect("open_or_create must reject wrong-worktree guard");
    assert!(err_open_cr.is_unsafe_path(), "got {err_open_cr:?}");

    let err_reset =
        IrCacheDb::try_safe_reset_under_lock(&layout_b, &guard_a, db_b_ino, IrCacheLimits::default())
            .expect_err("try_safe_reset_under_lock must reject wrong-worktree guard");
    assert!(err_reset.is_unsafe_path(), "got {err_reset:?}");
    assert!(layout_b.ir_cache_file.exists(), "worktree B DB must remain untouched");

    // Open B with B's guard, then attempt write_snapshot with A's guard.
    let mut lock_b = WorktreeCacheBuildLock::open(&layout_b).unwrap();
    let guard_b = lock_b.acquire().unwrap();
    let mut db_b = IrCacheDb::open_existing(&layout_b, IrCacheLimits::default(), &guard_b)
        .unwrap()
        .unwrap();
    let err_write = db_b
        .write_snapshot(&sample_snapshot("wt_guard_b"), &guard_a)
        .unwrap_err();
    assert!(err_write.is_unsafe_path(), "got {err_write:?}");
}

#[test]
fn p2a6_c1_deterministic_open_close_reset_lifecycle_interleavings() {
    let tmp = TempDir::new().unwrap();

    // (A) Reset attempted while open_existing_with_hook is paused mid-open -> Bypassed, DB intact
    {
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_interleave_a").unwrap();
        layout.ensure_dirs().unwrap();
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        {
            let mut db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db.write_snapshot(&sample_snapshot("wt_interleave_a"), &guard).unwrap();
        }
        let db = IrCacheDb::open_existing_with_hook(&layout, IrCacheLimits::default(), &guard, || {
            let outcome = IrCacheDb::try_safe_reset_under_lock(
                &layout,
                &guard,
                None,
                IrCacheLimits::default(),
            )
            .unwrap();
            assert!(
                matches!(outcome, IrCacheResetOutcome::Bypassed { .. }),
                "reset during open_impl must bypass, got {outcome:?}"
            );
            assert!(layout.ir_cache_file.exists());
        })
        .unwrap()
        .unwrap();
        assert_eq!(db.load_snapshot().unwrap().unwrap().meta.worktree_id, "wt_interleave_a");
        drop(db);
    }

    // (B) Open + nested reset + cross-process flock check while try_safe_reset_under_lock_with_hook is paused mid-reset
    {
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_interleave_b").unwrap();
        layout.ensure_dirs().unwrap();
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        {
            let mut db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db.write_snapshot(&sample_snapshot("wt_interleave_b"), &guard).unwrap();
        }
        let outcome = IrCacheDb::try_safe_reset_under_lock_with_hook(
            &layout,
            &guard,
            None,
            IrCacheLimits::default(),
            || {
                let err = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
                    .err()
                    .expect("open_existing during active reset must fail with BusyTimeout");
                assert!(err.is_busy(), "expected BusyTimeout, got {err:?}");

                let nested = IrCacheDb::try_safe_reset_under_lock(
                    &layout,
                    &guard,
                    None,
                    IrCacheLimits::default(),
                )
                .unwrap();
                assert!(matches!(nested, IrCacheResetOutcome::Bypassed { .. }));

                // Prove cooperating cross-process exclusion is active throughout destructive reset.
                let out = Command::new("python3")
                    .arg("-c")
                    .arg(
                        "import fcntl, sys\nf = open(sys.argv[1], 'r+')\ntry:\n    fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)\n    sys.exit(0)\nexcept BlockingIOError:\n    sys.exit(42)\n",
                    )
                    .arg(&layout.lock_file)
                    .output()
                    .expect("spawn flock probe");
                assert_eq!(
                    out.status.code(),
                    Some(42),
                    "external process must not acquire build.lock during reset"
                );
            },
        )
        .unwrap();
        assert_eq!(outcome, IrCacheResetOutcome::Reset);
        assert!(!layout.ir_cache_file.exists());
        let db2 = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
        drop(db2);
    }

    // (C) Failed open_existing on corrupt DB releases OpenLifecycleToken cleanly (no leak)
    {
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_interleave_c").unwrap();
        layout.ensure_dirs().unwrap();
        fs::write(&layout.ir_cache_file, b"").unwrap();
        fs::set_permissions(&layout.ir_cache_file, fs::Permissions::from_mode(0o600)).unwrap();
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        let err = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
            .err()
            .expect("zero-byte DB must fail");
        assert!(err.is_corrupt_or_incompatible());
        let outcome = IrCacheDb::try_safe_reset_under_lock(
            &layout,
            &guard,
            None,
            IrCacheLimits::default(),
        )
        .unwrap();
        assert_eq!(outcome, IrCacheResetOutcome::Reset);
    }

    // (D) Real multi-threaded exclusion across WorktreeCacheBuildLock during reset
    {
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_interleave_d").unwrap();
        layout.ensure_dirs().unwrap();
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            drop(db);
        }
        let (tx_entered, rx_entered) = std::sync::mpsc::channel();
        let (tx_release, rx_release) = std::sync::mpsc::channel();
        let layout_t1 = layout.clone();
        let t1 = std::thread::spawn(move || {
            let mut lock = WorktreeCacheBuildLock::open(&layout_t1).unwrap();
            let guard = lock.acquire().unwrap();
            let outcome = IrCacheDb::try_safe_reset_under_lock_with_hook(
                &layout_t1,
                &guard,
                None,
                IrCacheLimits::default(),
                || {
                    tx_entered.send(()).unwrap();
                    rx_release.recv().unwrap();
                },
            )
            .unwrap();
            assert_eq!(outcome, IrCacheResetOutcome::Reset);
        });

        rx_entered.recv().unwrap();
        let layout_t2 = layout.clone();
        let (tx_t2_acquired, rx_t2_acquired) = std::sync::mpsc::channel();
        let t2 = std::thread::spawn(move || {
            let mut lock2 = WorktreeCacheBuildLock::open(&layout_t2).unwrap();
            let _guard2 = lock2.acquire().unwrap();
            tx_t2_acquired.send(()).unwrap();
        });

        // Thread 2 must remain blocked while Thread 1 holds guard inside reset.
        assert!(rx_t2_acquired.recv_timeout(Duration::from_millis(80)).is_err());
        tx_release.send(()).unwrap();
        t1.join().unwrap();
        rx_t2_acquired.recv_timeout(Duration::from_secs(2)).unwrap();
        t2.join().unwrap();
    }
}

#[test]
fn p2a6_c1_active_wal_reader_same_process_and_cross_process_bypass_reset() {
    use std::io::{BufRead, BufReader, Write};

    let tmp = TempDir::new().unwrap();

    // (a) Same-process active WAL reader (BEGIN DEFERRED; SELECT ...)
    {
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_wal_same").unwrap();
        layout.ensure_dirs().unwrap();
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let mut db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db.write_snapshot(&sample_snapshot("wt_wal_same"), &guard).unwrap();
        }
        let canon_db = fs::canonicalize(&layout.ir_cache_file).unwrap();
        let reader = Connection::open_with_flags(
            &canon_db,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .unwrap();
        reader.execute_batch("BEGIN DEFERRED;").unwrap();
        let v1: String = reader
            .query_row("SELECT worktree_id FROM cache_meta WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v1, "wt_wal_same");

        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        let outcome =
            IrCacheDb::try_safe_reset_under_lock(&layout, &guard, None, IrCacheLimits::default())
                .unwrap();
        assert!(
            matches!(outcome, IrCacheResetOutcome::Bypassed { .. }),
            "same-process active WAL reader must bypass reset, got {outcome:?}"
        );
        assert!(layout.ir_cache_file.exists());
        let v2: String = reader
            .query_row("SELECT worktree_id FROM cache_meta WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v2, "wt_wal_same");
        let jm: String = reader.query_row("PRAGMA journal_mode;", [], |r| r.get(0)).unwrap();
        assert_eq!(jm.to_ascii_lowercase(), "wal");
        reader.execute_batch("ROLLBACK;").unwrap();
    }

    // (b) Cross-process active WAL reader + cooperating cross-process build.lock exclusion
    {
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_wal_cross").unwrap();
        layout.ensure_dirs().unwrap();
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let mut db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db.write_snapshot(&sample_snapshot("wt_wal_cross"), &guard).unwrap();
        }

        let mut child = Command::new("python3")
            .arg("-c")
            .arg(
                "import sqlite3, sys\n\
                 c = sqlite3.connect(sys.argv[1], timeout=5)\n\
                 c.execute('BEGIN DEFERRED')\n\
                 v1 = c.execute('SELECT worktree_id FROM cache_meta WHERE id = 1').fetchone()[0]\n\
                 print(f'READY:{v1}', flush=True)\n\
                 sys.stdin.readline()\n\
                 v2 = c.execute('SELECT worktree_id FROM cache_meta WHERE id = 1').fetchone()[0]\n\
                 jm = c.execute('PRAGMA journal_mode').fetchone()[0]\n\
                 assert v1 == v2 == 'wt_wal_cross', (v1, v2)\n\
                 assert jm.lower() == 'wal', jm\n\
                 c.rollback()\n\
                 c.close()\n",
            )
            .arg(&layout.ir_cache_file)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn python3 WAL reader");

        let mut stdout_reader = BufReader::new(child.stdout.take().unwrap());
        let mut ready_line = String::new();
        stdout_reader.read_line(&mut ready_line).unwrap();
        assert_eq!(ready_line.trim(), "READY:wt_wal_cross");

        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let outcome = IrCacheDb::try_safe_reset_under_lock(
                &layout,
                &guard,
                None,
                IrCacheLimits::default(),
            )
            .unwrap();
            assert!(
                matches!(outcome, IrCacheResetOutcome::Bypassed { .. }),
                "cross-process active WAL reader must bypass reset, got {outcome:?}"
            );
            assert!(layout.ir_cache_file.exists());
        }

        writeln!(child.stdin.as_mut().unwrap(), "GO").unwrap();
        let status = child.wait().unwrap();
        assert!(status.success(), "child WAL reader failed post-probe verification");

        // Also prove cooperating cross-process build.lock exclusion blocks acquire().
        let mut lock_holder = Command::new("python3")
            .arg("-c")
            .arg(
                "import fcntl, sys, time\n\
                 f = open(sys.argv[1], 'r+')\n\
                 fcntl.flock(f.fileno(), fcntl.LOCK_EX)\n\
                 print('LOCKED', flush=True)\n\
                 time.sleep(0.2)\n\
                 fcntl.flock(f.fileno(), fcntl.LOCK_UN)\n\
                 f.close()\n",
            )
            .arg(&layout.lock_file)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn lock holder");
        let mut lock_out = BufReader::new(lock_holder.stdout.take().unwrap());
        let mut locked_line = String::new();
        lock_out.read_line(&mut locked_line).unwrap();
        assert_eq!(locked_line.trim(), "LOCKED");

        let t0 = Instant::now();
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let _guard = lock.acquire().unwrap();
        let elapsed = t0.elapsed();
        assert!(
            elapsed >= Duration::from_millis(120),
            "WorktreeCacheBuildLock::acquire did not wait for cross-process flock ({elapsed:?})"
        );
        let _ = lock_holder.wait();
    }
}

#[test]
fn p2a6_c2_checked_sqlite_integer_boundaries_reject_overflow_and_negatives() {
    let tmp = TempDir::new().unwrap();
    let layout = GraphWorktreeLayout::new(tmp.path(), "wt_c2_bounds").unwrap();
    layout.ensure_dirs().unwrap();
    let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
    let guard = lock.acquire().unwrap();
    {
        let mut db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
        db.write_snapshot(&sample_snapshot("wt_c2_bounds"), &guard).unwrap();
    }

    let canon_db = fs::canonicalize(&layout.ir_cache_file).unwrap();
    let cases = [
        ("UPDATE cache_meta SET builder_semantics_ver = 4294967298 WHERE id = 1;", true),
        ("UPDATE cache_meta SET builder_semantics_ver = -1 WHERE id = 1;", true),
        ("UPDATE cache_meta SET normalizer_ver = 65537 WHERE id = 1;", true),
        ("UPDATE cache_meta SET normalizer_ver = -1 WHERE id = 1;", true),
        ("UPDATE cache_meta SET enabled_langs_mask = -1 WHERE id = 1;", true),
        ("UPDATE cache_meta SET last_generation_id = -5 WHERE id = 1;", false),
        ("UPDATE cache_meta SET updated_at_unix = -1 WHERE id = 1;", false),
        ("UPDATE cached_files SET parse_error_count = -1 WHERE rel_path = 'a.py';", false),
        ("UPDATE cached_files SET parse_error_count = 4294967297 WHERE rel_path = 'a.py';", false),
        ("UPDATE cached_files SET has_wildcard_import = 2 WHERE rel_path = 'a.py';", false),
        ("UPDATE cached_files SET has_wildcard_import = -1 WHERE rel_path = 'a.py';", false),
        ("UPDATE cached_files SET updated_at_unix = -1 WHERE rel_path = 'a.py';", false),
    ];

    for (sql, expect_invalid_meta) in cases {
        {
            let mut db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db.write_snapshot(&sample_snapshot("wt_c2_bounds"), &guard).unwrap();
        }
        {
            let raw = Connection::open_with_flags(
                &canon_db,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
            .unwrap();
            raw.execute_batch(sql).unwrap();
        }
        let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
            .unwrap()
            .unwrap();
        let err = db.load_snapshot().unwrap_err();
        if expect_invalid_meta {
            assert!(
                matches!(err, IrCacheDbError::InvalidMetadata(_)),
                "SQL '{sql}' expected InvalidMetadata, got {err:?}"
            );
        } else {
            assert!(
                matches!(err, IrCacheDbError::Corrupt(_)),
                "SQL '{sql}' expected Corrupt, got {err:?}"
            );
        }
    }
}

#[test]
fn p2a6_c1_reset_probe_fails_closed_on_non_corruption_errors() {
    let tmp = TempDir::new().unwrap();
    let layout = GraphWorktreeLayout::new(tmp.path(), "wt_probe_fail_closed").unwrap();
    layout.ensure_dirs().unwrap();
    let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
    let guard = lock.acquire().unwrap();
    let snap = sample_snapshot("wt_probe_fail_closed");
    {
        let mut db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
        db.write_snapshot(&snap, &guard).unwrap();
    }

    // 0400 passes fstatat (regular, UID, 0o077 == 0, nlink == 1), but SQLite READ_WRITE probe
    // fails with a non-corruption error (ReadOnly/CannotOpen/etc.) -> must fail closed (Bypassed).
    fs::set_permissions(&layout.ir_cache_file, fs::Permissions::from_mode(0o400)).unwrap();
    let outcome =
        IrCacheDb::try_safe_reset_under_lock(&layout, &guard, None, IrCacheLimits::default())
            .unwrap();
    assert!(
        matches!(outcome, IrCacheResetOutcome::Bypassed { .. }),
        "non-corruption probe error must fail closed (Bypassed), got {outcome:?}"
    );
    assert!(
        layout.ir_cache_file.exists(),
        "ir_cache.sqlite must NOT be unlinked on non-corruption probe error"
    );

    // Restore 0600 and confirm original snapshot is completely intact.
    fs::set_permissions(&layout.ir_cache_file, fs::Permissions::from_mode(0o600)).unwrap();
    let db2 = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
        .unwrap()
        .unwrap();
    assert_eq!(db2.load_snapshot().unwrap().unwrap(), snap);
}
