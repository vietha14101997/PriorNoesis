#![cfg(all(
    unix,
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust"
))]

use jev_graph::{
    CacheLoadOutcome, CacheWriteStatus, GraphIndexView, GraphPublisher, OwnedCsrView,
    PublishOptions, PublishOutcome,
};
use jev_storage::{IrCacheDb, IrCacheLimits, WorktreeCacheBuildLock, IR_CACHE_SCHEMA_VERSION};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn exec_sqlite(db_path: &Path, sql: &str) {
    let status = Command::new("python3")
        .arg("-c")
        .arg("import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.executescript(sys.argv[2]); c.commit(); c.close()")
        .arg(db_path)
        .arg(sql)
        .status()
        .expect("python3 sqlite3");
    assert!(status.success(), "sqlite script failed: {sql}");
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
    assert_eq!(IR_CACHE_SCHEMA_VERSION, 2);

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    let graphs_cold = tmp.path().join("graphs_cold");
    seed_tier1a_worktree(&ws);

    // 1. Publish gen-1 (Schema v2)
    let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(r1.outcome, PublishOutcome::Published { generation_id: 1, .. }));
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let gen1_path = layout.snapshots_dir.join("gen-000001.jev");
    assert!(gen1_path.exists());

    // 2. Replace ir_cache.sqlite with a controlled disposable Schema v1 database
    {
        let _ = fs::remove_file(&layout.ir_cache_file);
        let _ = fs::remove_file(layout.worktree_dir.join("ir_cache.sqlite-wal"));
        let _ = fs::remove_file(layout.worktree_dir.join("ir_cache.sqlite-shm"));
        exec_sqlite(
            &layout.ir_cache_file,
            "CREATE TABLE cache_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                worktree_id TEXT NOT NULL,
                builder_semantics_ver INTEGER NOT NULL,
                ir_codec_version INTEGER NOT NULL,
                normalizer_ver INTEGER NOT NULL,
                py_grammar_epoch INTEGER NOT NULL,
                ts_grammar_epoch INTEGER NOT NULL,
                js_grammar_epoch INTEGER NOT NULL,
                rs_grammar_epoch INTEGER NOT NULL,
                enabled_langs_mask INTEGER NOT NULL,
                resolution_profile_id INTEGER NOT NULL,
                last_generation_id INTEGER NOT NULL DEFAULT 0,
                last_dirty_sig_hex TEXT NOT NULL DEFAULT '',
                community_state_blake3 TEXT NOT NULL DEFAULT '',
                community_state_blob BLOB,
                updated_at_unix INTEGER NOT NULL
             );
             CREATE TABLE cached_manifests (rel_path TEXT PRIMARY KEY, partition TEXT NOT NULL, content_blake3 TEXT NOT NULL, raw_bytes BLOB NOT NULL);
             CREATE TABLE cached_files (rel_path TEXT PRIMARY KEY, partition TEXT NOT NULL, content_blake3 TEXT NOT NULL, body_fp TEXT NOT NULL, file_resolution_fp TEXT NOT NULL, resolution_fp TEXT NOT NULL, resolution_completeness TEXT NOT NULL, parse_status TEXT NOT NULL, parse_error_count INTEGER NOT NULL, has_wildcard_import INTEGER NOT NULL, parsed_payload_blake3 TEXT NOT NULL, parsed_payload BLOB NOT NULL, resolved_payload_blake3 TEXT NOT NULL, resolved_payload BLOB NOT NULL, updated_at_unix INTEGER NOT NULL);
             CREATE TABLE file_deps (src_file TEXT NOT NULL, dst_file TEXT NOT NULL, PRIMARY KEY (src_file, dst_file));
             CREATE TABLE unresolved_waiters (waiter_key TEXT NOT NULL, waiting_file TEXT NOT NULL, PRIMARY KEY (waiter_key, waiting_file));
             PRAGMA user_version = 1;",
        );
    }
    fs::set_permissions(&layout.ir_cache_file, fs::Permissions::from_mode(0o600)).unwrap();

    // 3. Modify 1 file and publish -> must detect Schema v1 -> IncompatibleReset -> rebuild -> preserve gen-1
    fs::write(
        ws.join("py/core.py"),
        "def py_base(x):\n    return x + 2\n",
    )
    .unwrap();
    let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert_eq!(r2.cache_stats.load_outcome, CacheLoadOutcome::IncompatibleReset);
    assert_eq!(r2.cache_stats.reset_count, 1);
    assert_eq!(r2.cache_stats.write_status, CacheWriteStatus::Written);
    assert!(gen1_path.exists(), "previously published gen-000001.jev must be preserved");

    // Verify Schema v2 user_version & canonical grammar_epochs_json
    {
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
            .unwrap()
            .unwrap();
        let snap_v2 = db.load_snapshot_v2().unwrap().unwrap();
        assert_eq!(
            snap_v2.meta.grammar_epochs_json,
            r#"{"javascript":1,"python":1,"rust":1,"typescript":1}"#
        );
        assert_eq!(snap_v2.meta.grammar_epochs_blake3.len(), 64);
    }

    // 4. Subsequent edit achieves CacheLoadOutcome::Hit and cold/warm CSR + community equivalence
    fs::write(
        ws.join("py/core.py"),
        "def py_base(x):\n    return x + 3\n",
    )
    .unwrap();
    let r3 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert_eq!(r3.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(r3.cache_stats.write_status, CacheWriteStatus::Written);

    // 5. Tampering grammar_epochs_json or grammar_epochs_blake3 triggers IncompatibleReset
    for sql in [
        r#"UPDATE cache_meta SET grammar_epochs_json = '{"javascript":1,"python":2,"rust":1,"typescript":1}' WHERE id = 1;"#,
        r#"UPDATE cache_meta SET grammar_epochs_json = '{"python": 1}' WHERE id = 1;"#,
        r#"UPDATE cache_meta SET grammar_epochs_blake3 = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' WHERE id = 1;"#,
    ] {
        exec_sqlite(&layout.ir_cache_file, sql);
        fs::write(
            ws.join("ts/app.ts"),
            format!(
                "export function ts_run(x: number): number {{ return x + {}; }}\n",
                sql.len()
            ),
        )
        .unwrap();
        let r_tamper = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert_eq!(
            r_tamper.cache_stats.load_outcome,
            CacheLoadOutcome::IncompatibleReset,
            "SQL '{sql}' must trigger IncompatibleReset"
        );
    }

    // 6. Cold vs Warm equivalence check
    let _ = GraphPublisher::publish_worktree(&ws, &graphs_cold, &PublishOptions::default()).unwrap();
    let warm_view = OwnedCsrView::open_latest(&layout).unwrap();
    let cold_layout = GraphPublisher::layout_for_worktree(&ws, &graphs_cold).unwrap();
    let cold_view = OwnedCsrView::open_latest(&cold_layout).unwrap();
    assert_eq!(warm_view.node_count(), cold_view.node_count());
    assert_eq!(warm_view.edge_count(), cold_view.edge_count());
    assert_eq!(warm_view.community_names(), cold_view.community_names());
}

#[test]
fn ckpt_2b0_active_wal_reader_blocks_v1_reset_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    seed_tier1a_worktree(&ws);

    GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();

    // Hold an active external WAL read transaction on ir_cache.sqlite and downgrade user_version=1
    let mut reader = Command::new("python3")
        .arg("-c")
        .arg(
            "import sqlite3, sys, time; \
             c = sqlite3.connect(sys.argv[1]); \
             c.execute('PRAGMA user_version = 1'); \
             c.commit(); \
             c.execute('BEGIN DEFERRED'); \
             c.execute('SELECT COUNT(*) FROM cache_meta').fetchone(); \
             print('READER_READY', flush=True); \
             sys.stdin.readline(); \
             c.close()",
        )
        .arg(&layout.ir_cache_file)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn external WAL reader");
    {
        use std::io::{BufRead, BufReader};
        let mut out = BufReader::new(reader.stdout.take().unwrap());
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "READER_READY");
    }

    fs::write(ws.join("py/core.py"), "def py_base(x):\n    return x + 99\n").unwrap();
    let res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert_eq!(res.cache_stats.load_outcome, CacheLoadOutcome::UnsafeResetBypass);
    drop(reader.stdin.take());
    let _ = reader.wait();

    // Latest CSR snapshot remains valid and readable
    let view = OwnedCsrView::open_latest(&layout).unwrap();
    assert!(view.lookup_symbol("py/core.py::py_base#function").is_some());
}

#[cfg(feature = "tier1b-langs")]
#[test]
fn ckpt_2b0_tier1b_grammars_registered_and_abi_valid_without_advertising_adapters() {
    use jev_graph::scanner::{
        enabled_implemented_langs_mask, enabled_tier1a_langs_mask, scan_workspace_worktree,
        ScanOptions,
    };
    use jev_graph::{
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
        assert_eq!(d.support_status, LanguageSupportStatus::GrammarRegisteredAdapterPending);
        assert!(!d.is_active_implemented());
        assert_eq!(d.grammar_epoch, None);
    }

    assert_ne!(compiled_grammars_mask(), enabled_implemented_langs_mask());
    assert_eq!(enabled_implemented_langs_mask(), enabled_tier1a_langs_mask());
    assert_eq!(
        implemented_grammar_epochs().keys().cloned().collect::<Vec<_>>(),
        vec!["javascript", "python", "rust", "typescript"]
    );

    // Mixed workspace with Tier 1B sources & manifests must produce identical Tier 1A snapshot, GraphIr & CSR
    let tmp = TempDir::new().unwrap();
    let ws_a = tmp.path().join("ws_a");
    let ws_b = tmp.path().join("ws_b");
    seed_tier1a_worktree(&ws_a);
    seed_tier1a_worktree(&ws_b);

    fs::write(ws_b.join("go.mod"), "module example.com/app\ngo 1.22\n").unwrap();
    fs::write(ws_b.join("main.go"), "package main\nfunc main() {}\n").unwrap();
    fs::write(ws_b.join("App.java"), "public class App {}\n").unwrap();
    fs::write(ws_b.join("App.csproj"), "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n").unwrap();
    fs::write(ws_b.join("Program.cs"), "class Program {}\n").unwrap();
    fs::write(ws_b.join("lib.c"), "int c_fn(void) { return 1; }\n").unwrap();
    fs::write(ws_b.join("lib.hpp"), "int cpp_fn();\n").unwrap();
    fs::write(ws_b.join("run.sh"), "#!/usr/bin/env bash\necho ok\n").unwrap();

    let snap_a = scan_workspace_worktree(&ws_a).unwrap();
    let snap_b = scan_workspace_worktree(&ws_b).unwrap();
    assert_eq!(snap_a.sources, snap_b.sources);
    assert_eq!(snap_a.manifests, snap_b.manifests);
    assert_eq!(snap_a.digest.dirty_sig, snap_b.digest.dirty_sig);

    let g_a = WorkspaceGraphBuilder::build_full_from_dir(&ws_a).unwrap().into_graph();
    let g_b = WorkspaceGraphBuilder::build_full_from_dir(&ws_b).unwrap().into_graph();
    assert_eq!(g_a, g_b);

    assert_eq!(ScanOptions::default().enabled_langs_mask, enabled_tier1a_langs_mask());
    for p in ["main.go", "App.java", "Program.cs", "lib.c", "lib.hpp", "run.sh"] {
        assert_eq!(UnifiedSymbolResolver::expected_ast_v2_lang_for_path(p), None);
    }
}
