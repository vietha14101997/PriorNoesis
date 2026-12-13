#![cfg(all(
    unix,
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust"
))]

use priornoesis_graph::{
    validate_framed_snapshot, CacheLoadOutcome, CacheWriteStatus, CommunityPolicy, GraphIndexView,
    GraphPublisher, OwnedCsrView, PublishOptions, PublishOutcome, WorkspaceGraphBuilder,
};
use priornoesis_storage::{
    compute_grammar_epochs_blake3, DurabilityStatus, IrCacheDb, IrCacheDbError, IrCacheLimits,
    WorktreeCacheBuildLock, IR_CACHE_SCHEMA_VERSION,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use tempfile::TempDir;

struct ChildGuard(Option<Child>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn exec_sqlite(db_path: &Path, sql: &str) {
    let status = Command::new("python3")
        .arg("-c")
        .arg("import os, sqlite3, sys; os.umask(0o077); c = sqlite3.connect(sys.argv[1]); c.executescript(sys.argv[2]); c.commit(); c.close()")
        .arg(db_path)
        .arg(sql)
        .status()
        .expect("python3 sqlite3");
    assert!(status.success(), "sqlite script failed: {sql}");
}

fn query_sqlite_i64(db_path: &Path, sql: &str) -> i64 {
    let out = Command::new("python3")
        .arg("-c")
        .arg("import os, sqlite3, sys; os.umask(0o077); c = sqlite3.connect(sys.argv[1]); print(c.execute(sys.argv[2]).fetchone()[0]); c.close()")
        .arg(db_path)
        .arg(sql)
        .output()
        .expect("spawn python3 sqlite3");
    assert!(
        out.status.success(),
        "sqlite3 query failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().parse().unwrap()
}

/// Plant a genuine historical 16-column Schema v1 SQLite database in WAL mode with 0o600 permissions.
fn plant_genuine_schema_v1_wal_db(layout: &priornoesis_storage::GraphWorktreeLayout) {
    let _ = fs::remove_file(&layout.ir_cache_file);
    let _ = fs::remove_file(layout.worktree_dir.join("ir_cache.sqlite-wal"));
    let _ = fs::remove_file(layout.worktree_dir.join("ir_cache.sqlite-shm"));

    let script = r#"
import os, sqlite3, sys
os.umask(0o077)
db_path, wt_id = sys.argv[1], sys.argv[2]
c = sqlite3.connect(db_path, timeout=5)
c.executescript("""
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
CREATE TABLE cache_meta (
    id                      INTEGER PRIMARY KEY CHECK (id = 1),
    worktree_id             TEXT NOT NULL,
    builder_semantics_ver   INTEGER NOT NULL,
    ir_codec_version        INTEGER NOT NULL,
    normalizer_ver          INTEGER NOT NULL,
    py_grammar_epoch        INTEGER NOT NULL,
    ts_grammar_epoch        INTEGER NOT NULL,
    js_grammar_epoch        INTEGER NOT NULL,
    rs_grammar_epoch        INTEGER NOT NULL,
    enabled_langs_mask      INTEGER NOT NULL,
    resolution_profile_id   INTEGER NOT NULL,
    last_generation_id      INTEGER NOT NULL DEFAULT 0,
    last_dirty_sig_hex      TEXT NOT NULL DEFAULT '',
    community_state_blake3  TEXT NOT NULL DEFAULT '',
    community_state_blob    BLOB,
    updated_at_unix         INTEGER NOT NULL
);
CREATE TABLE cached_manifests (
    rel_path                TEXT PRIMARY KEY,
    partition               TEXT NOT NULL CHECK (partition IN ('ts_js','rust')),
    content_blake3          TEXT NOT NULL,
    raw_bytes               BLOB NOT NULL
);
CREATE TABLE cached_files (
    rel_path                TEXT PRIMARY KEY,
    partition               TEXT NOT NULL CHECK (partition IN ('python','ts_js','rust')),
    content_blake3          TEXT NOT NULL,
    body_fp                 TEXT NOT NULL,
    file_resolution_fp      TEXT NOT NULL,
    resolution_fp           TEXT NOT NULL,
    resolution_completeness TEXT NOT NULL CHECK (resolution_completeness IN ('complete','conservative_approximate')),
    parse_status            TEXT NOT NULL,
    parse_error_count       INTEGER NOT NULL,
    has_wildcard_import     INTEGER NOT NULL,
    parsed_payload_blake3   TEXT NOT NULL,
    parsed_payload          BLOB NOT NULL,
    resolved_payload_blake3 TEXT NOT NULL,
    resolved_payload        BLOB NOT NULL,
    updated_at_unix         INTEGER NOT NULL
);
CREATE INDEX idx_cached_files_partition ON cached_files(partition);
CREATE TABLE file_deps (
    src_file                TEXT NOT NULL REFERENCES cached_files(rel_path) ON DELETE CASCADE,
    dst_file                TEXT NOT NULL REFERENCES cached_files(rel_path) ON DELETE CASCADE,
    PRIMARY KEY (src_file, dst_file)
);
CREATE INDEX idx_file_deps_dst ON file_deps(dst_file, src_file);
CREATE TABLE unresolved_waiters (
    waiter_key              TEXT NOT NULL,
    waiting_file            TEXT NOT NULL REFERENCES cached_files(rel_path) ON DELETE CASCADE,
    PRIMARY KEY (waiter_key, waiting_file)
);
CREATE INDEX idx_waiters_file ON unresolved_waiters(waiting_file);
PRAGMA user_version = 1;
""")
c.execute(
    "INSERT INTO cache_meta (id, worktree_id, builder_semantics_ver, ir_codec_version, normalizer_ver, "
    "py_grammar_epoch, ts_grammar_epoch, js_grammar_epoch, rs_grammar_epoch, enabled_langs_mask, "
    "resolution_profile_id, last_generation_id, last_dirty_sig_hex, community_state_blake3, "
    "community_state_blob, updated_at_unix) VALUES (1, ?, 5, 1, 1, 1, 1, 1, 1, 15, 1, 1, '', '', NULL, 1700000000)",
    (wt_id,),
)
c.commit()
c.close()
"#;
    let status = Command::new("python3")
        .arg("-c")
        .arg(script)
        .arg(&layout.ir_cache_file)
        .arg(&layout.worktree_id)
        .status()
        .expect("plant genuine schema v1 WAL db");
    assert!(status.success(), "failed to plant genuine schema v1 WAL db");
    for sidecar in [
        &layout.ir_cache_file,
        &layout.worktree_dir.join("ir_cache.sqlite-wal"),
        &layout.worktree_dir.join("ir_cache.sqlite-shm"),
    ] {
        if sidecar.exists() {
            fs::set_permissions(sidecar, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    assert_eq!(query_sqlite_i64(&layout.ir_cache_file, "PRAGMA user_version;"), 1);
}

fn read_latest_snapshot_bytes(layout: &priornoesis_storage::GraphWorktreeLayout) -> Vec<u8> {
    let manifest_raw = fs::read_to_string(&layout.manifest_file).unwrap();
    let manifest: priornoesis_storage::GraphManifest = serde_json::from_str(&manifest_raw).unwrap();
    fs::read(layout.worktree_dir.join(&manifest.snapshot_file)).unwrap()
}

/// Normalized full semantic CSR snapshot comparison via `validate_framed_snapshot` + `OwnedCsrView`.
///
/// Compares:
/// - Header invariants (`format_version`, `abi_flags`, `git_oid_len`, `git_head_oid`, `dirty_sig`,
///   `file_count`, `node_count`, `edge_count`, `ast_coverage_bps`, `source_revision`)
/// - Per-file `FileCapability` and `file_community_id`
/// - Per-file `GraphNodeRef` (`canonical_key`, `name`, `kind`, `start_line`, `end_line`, `node_community_id`)
/// - Outgoing & incoming `CompactEdge`s resolved by `(src_canonical_key, dst_canonical_key, relation, confidence, source_line)`
/// - `community_names()` and inverted-index search hits
///
/// Limitation: `OwnedCsrView` exposes `CompactEdge` (`relation`, `confidence`, `source_line`) rather than
/// `EdgeProvenance` prose rationale; full `GraphIr` + `EdgeProvenance` equality is verified separately via `WorkspaceGraphBuilder`.
fn assert_normalized_csr_equivalent(
    layout_a: &priornoesis_storage::GraphWorktreeLayout,
    layout_b: &priornoesis_storage::GraphWorktreeLayout,
    files: &[&str],
) {
    let bytes_a = read_latest_snapshot_bytes(layout_a);
    let bytes_b = read_latest_snapshot_bytes(layout_b);
    let (hdr_a, _) = validate_framed_snapshot(&bytes_a, None).unwrap();
    let (hdr_b, _) = validate_framed_snapshot(&bytes_b, None).unwrap();
    let va = OwnedCsrView::from_bytes(&bytes_a).unwrap();
    let vb = OwnedCsrView::from_bytes(&bytes_b).unwrap();

    assert_eq!(hdr_a.format_version, hdr_b.format_version);
    assert_eq!(hdr_a.abi_flags, hdr_b.abi_flags);
    assert_eq!(hdr_a.git_oid_len, hdr_b.git_oid_len);
    assert_eq!(hdr_a.git_head_oid, hdr_b.git_head_oid);
    assert_eq!(hdr_a.dirty_sig, hdr_b.dirty_sig);
    assert_eq!(hdr_a.ast_coverage_bps, hdr_b.ast_coverage_bps);
    assert_eq!(va.source_revision(), vb.source_revision());
    assert_eq!(va.node_count(), vb.node_count());
    assert_eq!(va.edge_count(), vb.edge_count());
    assert_eq!(va.community_names(), vb.community_names());

    let mut id_to_key_a: BTreeMap<u32, String> = BTreeMap::new();
    let mut id_to_key_b: BTreeMap<u32, String> = BTreeMap::new();
    for f in files {
        assert_eq!(va.file_capability(f), vb.file_capability(f), "file_capability mismatch for {f}");
        assert_eq!(
            va.file_community_id(f),
            vb.file_community_id(f),
            "file_community_id mismatch for {f}"
        );
        let sa = va.symbols_in_file(f);
        let sb = vb.symbols_in_file(f);
        assert_eq!(sa.len(), sb.len(), "symbols_in_file len mismatch for {f}");
        for (na, nb) in sa.iter().zip(sb.iter()) {
            assert_eq!(na.canonical_key, nb.canonical_key);
            assert_eq!(na.name, nb.name);
            assert_eq!(na.kind, nb.kind);
            assert_eq!(na.start_line, nb.start_line);
            assert_eq!(na.end_line, nb.end_line);
            assert_eq!(
                va.node_community_id(na.id),
                vb.node_community_id(nb.id),
                "node_community_id mismatch for {}",
                na.canonical_key
            );
            id_to_key_a.insert(na.id.0, na.canonical_key.clone());
            id_to_key_b.insert(nb.id.0, nb.canonical_key.clone());
        }
    }
    assert_eq!(id_to_key_a.len(), va.node_count());
    assert_eq!(id_to_key_b.len(), vb.node_count());

    for f in files {
        for (na, nb) in va.symbols_in_file(f).iter().zip(vb.symbols_in_file(f).iter()) {
            let mut out_a: Vec<(String, u8, u8, u32)> = va
                .outgoing_compact_edges(na.id)
                .into_iter()
                .map(|e| {
                    (
                        id_to_key_a[&e.target_node].clone(),
                        e.relation as u8,
                        e.confidence as u8,
                        e.source_line,
                    )
                })
                .collect();
            let mut out_b: Vec<(String, u8, u8, u32)> = vb
                .outgoing_compact_edges(nb.id)
                .into_iter()
                .map(|e| {
                    (
                        id_to_key_b[&e.target_node].clone(),
                        e.relation as u8,
                        e.confidence as u8,
                        e.source_line,
                    )
                })
                .collect();
            out_a.sort();
            out_b.sort();
            assert_eq!(out_a, out_b, "outgoing_compact_edges mismatch for {}", na.canonical_key);

            let mut in_a: Vec<(String, u8, u8, u32)> = va
                .incoming_compact_edges(na.id)
                .into_iter()
                .map(|e| {
                    (
                        id_to_key_a[&e.target_node].clone(),
                        e.relation as u8,
                        e.confidence as u8,
                        e.source_line,
                    )
                })
                .collect();
            let mut in_b: Vec<(String, u8, u8, u32)> = vb
                .incoming_compact_edges(nb.id)
                .into_iter()
                .map(|e| {
                    (
                        id_to_key_b[&e.target_node].clone(),
                        e.relation as u8,
                        e.confidence as u8,
                        e.source_line,
                    )
                })
                .collect();
            in_a.sort();
            in_b.sort();
            assert_eq!(in_a, in_b, "incoming_compact_edges mismatch for {}", na.canonical_key);
        }
    }

    let query = vec!["py_base".to_string(), "ts_run".to_string(), "rs_run".to_string()];
    let hits_a: Vec<(String, u32)> = va
        .search_terms(&query, 16)
        .into_iter()
        .map(|h| (id_to_key_a[&h.node_id.0].clone(), h.score.to_bits()))
        .collect();
    let hits_b: Vec<(String, u32)> = vb
        .search_terms(&query, 16)
        .into_iter()
        .map(|h| (id_to_key_b[&h.node_id.0].clone(), h.score.to_bits()))
        .collect();
    assert_eq!(hits_a, hits_b, "inverted-index search_terms mismatch");
}

fn seed_tier1a_worktree(ws: &Path) {
    fs::create_dir_all(ws.join("py")).unwrap();
    fs::create_dir_all(ws.join("ts")).unwrap();
    fs::create_dir_all(ws.join("rs/src")).unwrap();

    fs::write(
        ws.join("py/core.py"),
        "def py_base(x):\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        ws.join("py/app.py"),
        "from py.core import py_base\n\ndef run():\n    return py_base(1)\n",
    )
    .unwrap();
    fs::write(
        ws.join("tsconfig.json"),
        br#"{ "compilerOptions": { "moduleResolution": "bundler" } }"#,
    )
    .unwrap();
    fs::write(
        ws.join("ts/app.ts"),
        "export function ts_run(x: number): number { return x + 1; }\n",
    )
    .unwrap();
    fs::write(
        ws.join("rs/Cargo.toml"),
        "[package]\nname = \"ckpt2b0\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(
        ws.join("rs/src/lib.rs"),
        "pub fn rs_run() -> i32 { 1 }\n",
    )
    .unwrap();
}

#[test]
fn ckpt_2b0_schema_v1_to_v2_incompatible_reset_preserves_gen1_and_cold_warm_equiv() {
    assert_eq!(IR_CACHE_SCHEMA_VERSION, 3);

    let files = [
        "py/core.py",
        "py/app.py",
        "ts/app.ts",
        "rs/src/lib.rs",
    ];
    // Disposable retention setting to inspect gen-000001.jev across multi-generation transitions
    // without modifying production GC defaults.
    let retain_opts = PublishOptions {
        keep_recent_generations: 6,
        ..PublishOptions::default()
    };

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    let graphs_v2_native = tmp.path().join("graphs_v2_native");
    let graphs_cold = tmp.path().join("graphs_cold");
    seed_tier1a_worktree(&ws);

    // 1. Publish gen-1 (S0) and capture gen-000001.jev exact bytes & (dev, ino)
    let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &retain_opts).unwrap();
    assert!(matches!(r1.outcome, PublishOutcome::Published { generation_id: 1, .. }));
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let gen1_path = layout.snapshots_dir.join("gen-000001.jev");
    let gen1_bytes_before = fs::read(&gen1_path).unwrap();
    let gen1_meta_before = fs::metadata(&gen1_path).unwrap();
    let gen1_dev_ino = (gen1_meta_before.dev(), gen1_meta_before.ino());
    assert!(OwnedCsrView::from_bytes(&gen1_bytes_before).is_ok());

    // 2. Plant a genuine historical 16-column Schema v1 WAL database
    plant_genuine_schema_v1_wal_db(&layout);

    // 3. Edit S0 -> S1 and publish gen-2 -> exactly 1 IncompatibleReset -> preserve gen-1 bytes & identity
    fs::write(
        ws.join("py/core.py"),
        "def py_base(x):\n    return x + 2\n",
    )
    .unwrap();
    let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &retain_opts).unwrap();
    assert!(matches!(r2.outcome, PublishOutcome::Published { generation_id: 2, .. }));
    assert_eq!(r2.durability, DurabilityStatus::Confirmed);
    assert_eq!(r2.cache_stats.load_outcome, CacheLoadOutcome::IncompatibleReset);
    assert_eq!(r2.cache_stats.reset_count, 1);
    assert_eq!(r2.cache_stats.write_status, CacheWriteStatus::Written);
    assert_eq!(
        query_sqlite_i64(&layout.ir_cache_file, "PRAGMA user_version;"),
        i64::from(priornoesis_storage::IR_CACHE_SCHEMA_VERSION)
    );

    let gen1_meta_after_r2 = fs::metadata(&gen1_path).unwrap();
    assert_eq!((gen1_meta_after_r2.dev(), gen1_meta_after_r2.ino()), gen1_dev_ino);
    assert_eq!(fs::read(&gen1_path).unwrap(), gen1_bytes_before);
    assert!(OwnedCsrView::from_bytes(&fs::read(&gen1_path).unwrap()).is_ok());

    {
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
            .unwrap()
            .unwrap();
        let snap_v2 = db.load_snapshot_v2().unwrap().unwrap();
        let mut expected_map = std::collections::BTreeMap::new();
        expected_map.insert("javascript", 1u32);
        expected_map.insert("python", 1u32);
        expected_map.insert("rust", 1u32);
        expected_map.insert("typescript", 1u32);
        if cfg!(feature = "lang-bash") {
            expected_map.insert("bash", 1u32);
        }
        if cfg!(feature = "lang-c") {
            expected_map.insert("c", 1u32);
        }
        if cfg!(feature = "lang-cpp") {
            expected_map.insert("cpp", 1u32);
        }
        if cfg!(feature = "lang-csharp") {
            expected_map.insert("csharp", 1u32);
        }
        if cfg!(feature = "lang-go") {
            expected_map.insert("go", 1u32);
        }
        if cfg!(feature = "lang-java") {
            expected_map.insert("java", 1u32);
        }
        if cfg!(feature = "lang-kotlin") {
            expected_map.insert("kotlin", 1u32);
        }
        if cfg!(feature = "lang-swift") {
            expected_map.insert("swift", 1u32);
        }
        let expected_epochs = format!(
            "{{{}}}",
            expected_map
                .iter()
                .map(|(k, v)| format!("\"{k}\":{v}"))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert_eq!(snap_v2.meta.grammar_epochs_json, expected_epochs);
        assert_eq!(
            snap_v2.meta.grammar_epochs_blake3,
            compute_grammar_epochs_blake3(&layout.worktree_id, &snap_v2.meta.grammar_epochs_json)
        );
    }

    // Seed matched-history native Schema v2 reference at S1 (gen-1)
    let r_nat1 = GraphPublisher::publish_worktree(&ws, &graphs_v2_native, &retain_opts).unwrap();
    assert_eq!(r_nat1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
    let nat_layout = GraphPublisher::layout_for_worktree(&ws, &graphs_v2_native).unwrap();

    // 4. Edit S1 -> S2: both recovered & native-v2 achieve Hit under matched IncrementalHysteresis history
    fs::write(
        ws.join("py/core.py"),
        "def py_base(x):\n    return x + 3\n",
    )
    .unwrap();
    let r3 = GraphPublisher::publish_worktree(&ws, &graphs, &retain_opts).unwrap();
    assert_eq!(r3.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(r3.cache_stats.reset_count, 0);
    assert_eq!(r3.cache_stats.files_reparsed, 1);
    assert_eq!(r3.cache_stats.write_status, CacheWriteStatus::Written);

    let r_nat2 = GraphPublisher::publish_worktree(&ws, &graphs_v2_native, &retain_opts).unwrap();
    assert_eq!(r_nat2.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(r_nat2.cache_stats.reset_count, 0);
    assert_eq!(r_nat2.cache_stats.files_reparsed, 1);
    assert_normalized_csr_equivalent(&layout, &nat_layout, &files);

    // Also verify matched ForceRecompute warm Hit vs completely cold build on S2 -> S3
    let mut inc_builder = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    let s3_core = b"def py_base(x):\n    return x + 4\n".to_vec();
    fs::write(ws.join("py/core.py"), &s3_core).unwrap();
    let mut upd = BTreeMap::new();
    upd.insert("py/core.py".to_string(), s3_core);
    inc_builder
        .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    let cold_builder = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    assert_eq!(inc_builder.graph(), cold_builder.graph());
    assert!(inc_builder.graph().validate_invariants().is_ok());

    let r4 = GraphPublisher::publish_worktree_with_full_options(
        &ws,
        &graphs,
        &retain_opts,
        &mut Default::default(),
        Default::default(),
        Default::default(),
        IrCacheLimits::default(),
        CommunityPolicy::ForceRecompute,
    )
    .unwrap();
    assert_eq!(r4.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(r4.cache_stats.reset_count, 0);
    assert_eq!(r4.cache_stats.files_reparsed, 1);
    let _ = GraphPublisher::publish_worktree_with_community_policy(
        &ws,
        &graphs_cold,
        &retain_opts,
        CommunityPolicy::ForceRecompute,
    )
    .unwrap();
    let cold_layout = GraphPublisher::layout_for_worktree(&ws, &graphs_cold).unwrap();
    assert_normalized_csr_equivalent(&layout, &cold_layout, &files);

    // gen-000001.jev remains byte-identical and readable across all transitions
    assert_eq!(fs::read(&gen1_path).unwrap(), gen1_bytes_before);
    assert!(OwnedCsrView::from_bytes(&fs::read(&gen1_path).unwrap()).is_ok());

    // 5. Valid-but-incompatible regression: matching canonical digest with outdated runtime epoch
    // passes storage integrity validation and triggers IncompatibleReset (not CorruptReset).
    let outdated_json = r#"{"javascript":1,"python":99,"rust":1,"typescript":1}"#;
    let outdated_digest = compute_grammar_epochs_blake3(&layout.worktree_id, outdated_json);
    exec_sqlite(
        &layout.ir_cache_file,
        &format!(
            "UPDATE cache_meta SET py_grammar_epoch = 99, grammar_epochs_json = '{outdated_json}', grammar_epochs_blake3 = '{outdated_digest}' WHERE id = 1;"
        ),
    );
    {
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
            .unwrap()
            .unwrap();
        assert!(db.load_snapshot_v2().unwrap().is_some());
    }
    fs::write(ws.join("ts/app.ts"), "export function ts_run(x: number): number { return x + 10; }\n").unwrap();
    let r_compat = GraphPublisher::publish_worktree(&ws, &graphs, &retain_opts).unwrap();
    assert_eq!(r_compat.cache_stats.load_outcome, CacheLoadOutcome::IncompatibleReset);
    assert_eq!(r_compat.cache_stats.reset_count, 1);
    assert_eq!(r_compat.cache_stats.write_status, CacheWriteStatus::Written);

    // 6. Tampered storage metadata (all-zero digest, wrong digest, noncanonical JSON, column drift)
    // must fail storage load with InvalidMetadata and recover via IncompatibleReset.
    for (idx, sql) in [
        format!(
            "UPDATE cache_meta SET grammar_epochs_blake3 = '{}' WHERE id = 1;",
            "0".repeat(64)
        ),
        "UPDATE cache_meta SET grammar_epochs_blake3 = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' WHERE id = 1;".to_string(),
        r#"UPDATE cache_meta SET grammar_epochs_json = '{"python": 1}' WHERE id = 1;"#.to_string(),
        "UPDATE cache_meta SET py_grammar_epoch = 2 WHERE id = 1;".to_string(),
    ]
    .iter()
    .enumerate()
    {
        exec_sqlite(&layout.ir_cache_file, sql);
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
                .unwrap()
                .unwrap();
            assert!(
                matches!(db.load_snapshot_v2(), Err(IrCacheDbError::InvalidMetadata(_))),
                "SQL '{sql}' must fail storage integrity with InvalidMetadata"
            );
        }
        fs::write(
            ws.join("ts/app.ts"),
            format!("export function ts_run(x: number): number {{ return x + {}; }}\n", 20 + idx),
        )
        .unwrap();
        let r_tamper = GraphPublisher::publish_worktree(&ws, &graphs, &retain_opts).unwrap();
        assert_eq!(r_tamper.cache_stats.load_outcome, CacheLoadOutcome::IncompatibleReset);
        assert_eq!(r_tamper.cache_stats.reset_count, 1);
        assert_eq!(r_tamper.cache_stats.write_status, CacheWriteStatus::Written);
    }
}

#[test]
fn ckpt_2b0_schema_v1_active_wal_reader_and_writer_contention_and_recovery() {
    let files = [
        "py/core.py",
        "py/app.py",
        "ts/app.ts",
        "rs/src/lib.rs",
    ];
    let retain_opts = PublishOptions {
        keep_recent_generations: 6,
        ..PublishOptions::default()
    };

    let py_script = r#"
import os, select, sqlite3, sys
os.umask(0o077)
c = sqlite3.connect(sys.argv[1], timeout=5, isolation_level=None)
mode = sys.argv[2]
c.execute(mode)
if mode == "BEGIN IMMEDIATE":
    c.execute("UPDATE cache_meta SET updated_at_unix = updated_at_unix + 1 WHERE id = 1")
wt, bsv = c.execute("SELECT worktree_id, builder_semantics_ver FROM cache_meta WHERE id = 1").fetchone()
uv = c.execute("PRAGMA user_version").fetchone()[0]
print(f"READY:{wt}:{bsv}:{uv}", flush=True)
while True:
    r, _, _ = select.select([sys.stdin], [], [], 10.0)
    if not r:
        sys.stderr.write("timeout waiting for command\n")
        c.execute("ROLLBACK")
        c.close()
        sys.exit(2)
    line = sys.stdin.readline().strip()
    if line == "CHECK":
        wt2, bsv2 = c.execute("SELECT worktree_id, builder_semantics_ver FROM cache_meta WHERE id = 1").fetchone()
        uv2 = c.execute("PRAGMA user_version").fetchone()[0]
        print(f"STILL:{wt2}:{bsv2}:{uv2}", flush=True)
    elif line == "RELEASE" or line == "":
        c.execute("ROLLBACK")
        c.close()
        print("DONE", flush=True)
        break
"#;

    for (case_name, begin_mode) in [
        ("active_wal_reader", "BEGIN DEFERRED"),
        ("active_wal_writer", "BEGIN IMMEDIATE"),
    ] {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        let graphs_cold = tmp.path().join("graphs_cold");
        seed_tier1a_worktree(&ws);

        // Publish gen-1 (S0) and capture gen-000001.jev bytes & identity
        let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &retain_opts).unwrap();
        assert!(matches!(r1.outcome, PublishOutcome::Published { generation_id: 1, .. }));
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        let gen1_path = layout.snapshots_dir.join("gen-000001.jev");
        let gen1_bytes_before = fs::read(&gen1_path).unwrap();
        let gen1_meta_before = fs::metadata(&gen1_path).unwrap();
        let gen1_dev_ino = (gen1_meta_before.dev(), gen1_meta_before.ino());

        // Plant genuine Schema v1 WAL DB and record ir_cache.sqlite (dev, ino)
        plant_genuine_schema_v1_wal_db(&layout);
        let db_meta_before = fs::metadata(&layout.ir_cache_file).unwrap();
        let db_dev_ino_before = (db_meta_before.dev(), db_meta_before.ino());

        let child = Command::new("python3")
            .arg("-c")
            .arg(py_script)
            .arg(&layout.ir_cache_file)
            .arg(begin_mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut guard = ChildGuard(Some(child));
        let c_ref = guard.0.as_mut().unwrap();
        let mut reader = BufReader::new(c_ref.stdout.take().unwrap());
        let mut stdin = c_ref.stdin.take().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(
            line.trim(),
            format!("READY:{}:5:1", layout.worktree_id),
            "{case_name}: child did not reach ready state"
        );

        // Publish gen-2 (S1) under active contention -> UnsafeResetBypass, reset_count == 0, non-mutating write
        fs::write(ws.join("py/core.py"), "def py_base(x):\n    return x + 10\n").unwrap();
        let res = GraphPublisher::publish_worktree(&ws, &graphs, &retain_opts).unwrap();
        assert!(matches!(res.outcome, PublishOutcome::Published { generation_id: 2, .. }));
        assert_eq!(res.durability, DurabilityStatus::Confirmed);
        assert_eq!(res.cache_stats.load_outcome, CacheLoadOutcome::UnsafeResetBypass);
        assert_eq!(res.cache_stats.reset_count, 0);
        // Under active external reader or writer holding an open Schema v1 WAL tx,
        // IrCache::persist_snapshot hits SchemaVersionMismatch -> try_safe_reset_under_lock -> Bypassed -> FailedSkipped.
        assert!(
            matches!(res.cache_stats.write_status, CacheWriteStatus::FailedSkipped { ref reason } if !reason.is_empty()),
            "{case_name}: expected FailedSkipped, got {:?}",
            res.cache_stats.write_status
        );

        let db_meta_during = fs::metadata(&layout.ir_cache_file).unwrap();
        assert_eq!((db_meta_during.dev(), db_meta_during.ino()), db_dev_ino_before);
        let gen1_meta_during = fs::metadata(&gen1_path).unwrap();
        assert_eq!((gen1_meta_during.dev(), gen1_meta_during.ino()), gen1_dev_ino);
        assert_eq!(fs::read(&gen1_path).unwrap(), gen1_bytes_before);
        assert!(OwnedCsrView::from_bytes(&fs::read(&gen1_path).unwrap()).is_ok());

        let latest_view = OwnedCsrView::open_latest(&layout).unwrap();
        assert!(latest_view.lookup_symbol("py/core.py::py_base#function").is_some());

        if begin_mode == "BEGIN DEFERRED" {
            writeln!(stdin, "CHECK").unwrap();
            stdin.flush().unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(
                line.trim(),
                format!("STILL:{}:5:1", layout.worktree_id),
                "open WAL read tx must retain consistent Schema v1 snapshot"
            );
        }

        writeln!(stdin, "RELEASE").unwrap();
        stdin.flush().unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "DONE");
        let status = guard.0.take().unwrap().wait().unwrap();
        assert!(status.success(), "{case_name}: child exited non-zero");

        assert_eq!(query_sqlite_i64(&layout.ir_cache_file, "PRAGMA user_version;"), 1);

        // Post-release recovery #1 (S2): authorized IncompatibleReset -> Schema v2 written
        fs::write(ws.join("py/core.py"), "def py_base(x):\n    return x + 20\n").unwrap();
        let res_rec = GraphPublisher::publish_worktree(&ws, &graphs, &retain_opts).unwrap();
        assert!(matches!(res_rec.outcome, PublishOutcome::Published { generation_id: 3, .. }));
        assert_eq!(res_rec.durability, DurabilityStatus::Confirmed);
        assert_eq!(res_rec.cache_stats.load_outcome, CacheLoadOutcome::IncompatibleReset);
        assert_eq!(res_rec.cache_stats.reset_count, 1);
        assert_eq!(res_rec.cache_stats.write_status, CacheWriteStatus::Written);
        assert_eq!(
            query_sqlite_i64(&layout.ir_cache_file, "PRAGMA user_version;"),
            i64::from(priornoesis_storage::IR_CACHE_SCHEMA_VERSION)
        );
        assert_eq!(fs::read(&gen1_path).unwrap(), gen1_bytes_before);

        // Post-release recovery #2 (S3): subsequent Hit + matched ForceRecompute CSR equivalence
        fs::write(ws.join("py/core.py"), "def py_base(x):\n    return x + 30\n").unwrap();
        let res_hit = GraphPublisher::publish_worktree_with_full_options(
            &ws,
            &graphs,
            &retain_opts,
            &mut Default::default(),
            Default::default(),
            Default::default(),
            IrCacheLimits::default(),
            CommunityPolicy::ForceRecompute,
        )
        .unwrap();
        assert!(matches!(res_hit.outcome, PublishOutcome::Published { generation_id: 4, .. }));
        assert_eq!(res_hit.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(res_hit.cache_stats.reset_count, 0);
        assert_eq!(res_hit.cache_stats.files_reparsed, 1);
        assert_eq!(res_hit.cache_stats.write_status, CacheWriteStatus::Written);
        assert_eq!(fs::read(&gen1_path).unwrap(), gen1_bytes_before);
        assert!(OwnedCsrView::from_bytes(&fs::read(&gen1_path).unwrap()).is_ok());

        let _ = GraphPublisher::publish_worktree_with_community_policy(
            &ws,
            &graphs_cold,
            &retain_opts,
            CommunityPolicy::ForceRecompute,
        )
        .unwrap();
        let cold_layout = GraphPublisher::layout_for_worktree(&ws, &graphs_cold).unwrap();
        assert_normalized_csr_equivalent(&layout, &cold_layout, &files);
    }
}

#[cfg(feature = "tier1b-langs")]
#[test]
fn ckpt_2b0_tier1b_grammars_registered_and_abi_valid_without_advertising_adapters() {
    use priornoesis_graph::scanner::{
        enabled_implemented_langs_mask, enabled_tier1a_langs_mask,
        scan_workspace_worktree_with_options, ScanOptions,
    };
    use priornoesis_graph::{
        all_registered_languages, compiled_grammars_mask, implemented_grammar_epochs,
        verify_compiled_grammar_abi, LanguageId, LanguageSupportStatus, LanguageTier,
        UnifiedSymbolResolver, WorkspaceGraphBuilder,
    };
    for lang in [
        LanguageId::Go,
        LanguageId::Java,
        LanguageId::CSharp,
        LanguageId::C,
        LanguageId::Cpp,
        LanguageId::Bash,
    ] {
        assert!(
            verify_compiled_grammar_abi(lang).expect("Tier 1B grammar must load cleanly into tree_sitter::Parser"),
            "{} must be compiled under tier1b-langs",
            lang.canonical_name()
        );
    }

    let tier1b_descs: Vec<_> = all_registered_languages()
        .iter()
        .filter(|d| d.tier == LanguageTier::Tier1B)
        .collect();
    assert_eq!(tier1b_descs.len(), 6);
    for d in tier1b_descs {
        assert!(d.grammar_compiled);
        if matches!(
            d.id,
            LanguageId::Go
                | LanguageId::Java
                | LanguageId::CSharp
                | LanguageId::C
                | LanguageId::Cpp
                | LanguageId::Bash
        ) {
            // Checkpoint 2B.1 promoted Go, Phase 2B.2 promoted Java, Phase 2B.3 CS-B promoted C#, Phase 2B.4 promoted Bash, Phase 2B.5-C promoted C, and Phase 2B.5-CPP promoted C++ to Implemented.
            assert_eq!(d.support_status, LanguageSupportStatus::Implemented);
            assert!(d.is_active_implemented());
            assert_eq!(d.grammar_epoch, Some(1));
        } else {
            assert_eq!(
                d.support_status,
                LanguageSupportStatus::GrammarRegisteredAdapterPending
            );
            assert!(!d.is_active_implemented());
            assert_eq!(d.grammar_epoch, None);
        }
    }

    assert_eq!(compiled_grammars_mask(), enabled_implemented_langs_mask());
    let expected_impl_mask = enabled_tier1a_langs_mask()
        | priornoesis_graph::scanner::LANG_MASK_GO
        | priornoesis_graph::scanner::LANG_MASK_JAVA
        | priornoesis_graph::scanner::LANG_MASK_CSHARP
        | priornoesis_graph::scanner::LANG_MASK_C
        | priornoesis_graph::scanner::LANG_MASK_CPP
        | priornoesis_graph::scanner::LANG_MASK_BASH
        | if cfg!(feature = "lang-kotlin") {
            priornoesis_graph::scanner::LANG_MASK_KOTLIN
        } else {
            0
        }
        | if cfg!(feature = "lang-swift") {
            priornoesis_graph::scanner::LANG_MASK_SWIFT
        } else {
            0
        };
    assert_eq!(enabled_implemented_langs_mask(), expected_impl_mask);
    let mut expected_epochs = vec![
        "bash",
        "c",
        "cpp",
        "csharp",
        "go",
        "java",
        "javascript",
        "python",
        "rust",
        "typescript",
    ];
    if cfg!(feature = "lang-kotlin") {
        expected_epochs.push("kotlin");
    }
    if cfg!(feature = "lang-swift") {
        expected_epochs.push("swift");
    }
    expected_epochs.sort();
    assert_eq!(
        implemented_grammar_epochs().keys().cloned().collect::<Vec<_>>(),
        expected_epochs
    );

    // Mixed workspace with C++ sources under Tier 1A-only scan mask must produce identical Tier 1A snapshot
    let tmp = TempDir::new().unwrap();
    let ws_a = tmp.path().join("ws_a");
    let ws_b = tmp.path().join("ws_b");
    let ws_unimpl = tmp.path().join("ws_unimpl");
    seed_tier1a_worktree(&ws_a);
    seed_tier1a_worktree(&ws_b);
    seed_tier1a_worktree(&ws_unimpl);

    fs::write(ws_b.join("lib.hpp"), "int cpp_fn();\n").unwrap();
    fs::write(ws_unimpl.join("lib.zig"), "pub fn zigFn() i32 { return 1; }\n").unwrap();

    let tier1a_only_opts = ScanOptions {
        enabled_langs_mask: enabled_tier1a_langs_mask(),
        ..ScanOptions::default()
    };
    let snap_a = scan_workspace_worktree_with_options(&ws_a, &Default::default(), tier1a_only_opts).unwrap();
    let snap_b = scan_workspace_worktree_with_options(&ws_b, &Default::default(), tier1a_only_opts).unwrap();
    assert_eq!(snap_a.sources, snap_b.sources);
    assert_eq!(snap_a.manifests, snap_b.manifests);
    assert_eq!(snap_a.digest.dirty_sig, snap_b.digest.dirty_sig);

    let g_a = WorkspaceGraphBuilder::build_full_from_dir(&ws_a).unwrap().into_graph();
    let g_unimpl = WorkspaceGraphBuilder::build_full_from_dir(&ws_unimpl).unwrap().into_graph();
    assert_eq!(g_a, g_unimpl);

    assert_eq!(ScanOptions::default().enabled_langs_mask, expected_impl_mask);
    assert_eq!(
        UnifiedSymbolResolver::expected_ast_v2_lang_for_path("App.java"),
        Some("java")
    );
    assert_eq!(
        UnifiedSymbolResolver::expected_ast_v2_lang_for_path("Program.cs"),
        Some("csharp")
    );
    assert_eq!(
        UnifiedSymbolResolver::expected_ast_v2_lang_for_path("run.sh"),
        Some("bash")
    );
    assert_eq!(
        UnifiedSymbolResolver::expected_ast_v2_lang_for_path("lib.c"),
        Some("c")
    );
    assert_eq!(
        UnifiedSymbolResolver::expected_ast_v2_lang_for_path("lib.h"),
        Some("c")
    );
    assert_eq!(
        UnifiedSymbolResolver::expected_ast_v2_lang_for_path("lib.hpp"),
        Some("cpp")
    );
    assert_eq!(
        UnifiedSymbolResolver::expected_ast_v2_lang_for_path("App.kt"),
        Some("kotlin")
    );
    assert_eq!(
        UnifiedSymbolResolver::expected_ast_v2_lang_for_path("App.swift"),
        Some("swift")
    );
}
