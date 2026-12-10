#![cfg(all(
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]

use priornoesis_graph::ast_v2::{
    AST_V2_NORMALIZER_VER, BASH_GRAMMAR_EPOCH, CPP_GRAMMAR_EPOCH, CSHARP_GRAMMAR_EPOCH,
    C_GRAMMAR_EPOCH, GO_GRAMMAR_EPOCH, JAVASCRIPT_GRAMMAR_EPOCH, JAVA_GRAMMAR_EPOCH,
    KOTLIN_GRAMMAR_EPOCH, PYTHON_GRAMMAR_EPOCH, RUST_GRAMMAR_EPOCH, SWIFT_GRAMMAR_EPOCH,
    TYPESCRIPT_GRAMMAR_EPOCH,
};
use priornoesis_graph::cpp_ir::CPP_IR_CACHE_FORMAT_VER;
use priornoesis_graph::cpp_lang::CppParseStatus;
use priornoesis_graph::csr::{
    compile_graph_ir_to_csr, serialize_framed_snapshot, validate_framed_snapshot,
    CsrHeaderMetadata, CURRENT_ABI_FLAGS, CURRENT_BUILDER_SEMANTICS_VER, JEVIDX_FORMAT_VERSION,
};
use priornoesis_graph::ir::{
    FileIrSummary, IrIdentityStability, IrNode, IrResolutionCompleteness, NodeIdentityKind,
};
use priornoesis_graph::ir_cache::{CacheLoadOutcome, IrCache, IrCacheCompatKey, IR_CODEC_VERSION};
use priornoesis_graph::java_ir::JAVA_IR_CACHE_FORMAT_VER;
use priornoesis_graph::kotlin_ir::KT_IR_CACHE_FORMAT_VER;
use priornoesis_graph::kotlin_lang::{extract_kotlin_file, KotlinParseStatus};
use priornoesis_graph::scanner::{
    scan_workspace_worktree_with_options, ScanHooks, ScanOptions, BASH_SEMANTICS_COMPAT_VER,
    CPP_SEMANTICS_COMPAT_VER, CSHARP_SEMANTICS_COMPAT_VER, C_SEMANTICS_COMPAT_VER,
    GO_SEMANTICS_COMPAT_VER, JAVA_SEMANTICS_COMPAT_VER, KOTLIN_SEMANTICS_COMPAT_VER,
    LANG_MASK_JAVASCRIPT, LANG_MASK_PYTHON, LANG_MASK_RUST, LANG_MASK_TYPESCRIPT,
    SWIFT_SEMANTICS_COMPAT_VER,
};
use priornoesis_graph::swift_ir::SW_IR_CACHE_FORMAT_VER;
use priornoesis_graph::swift_lang::{extract_swift_file, SwiftParseStatus};
use priornoesis_graph::{
    BashGraphBuilder, Confidence, CppGraphBuilder, EdgeProvenanceKind, FileCapability, GraphIr,
    GraphPublisher, JavaGraphBuilder, KotlinGraphBuilder, PublishOptions, PublishOutcome,
    PythonGraphBuilder, RelationKind, RustGraphBuilder, TsJsGraphBuilder, UnifiedSymbolResolver,
    UnresolvedRefReason, WorkspaceGraphBuilder,
};
use priornoesis_storage::{
    GraphManifest, GraphWorktreeLayout, IrCacheDb, IrCacheLimits, WorktreeCacheBuildLock,
};
use priornoesis_symbol::{AnchorResolver, AnchorState, AnchorVerifyInput};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

fn frame_part_b3(h: &mut blake3::Hasher, tag: &[u8], val: &[u8]) {
    h.update(&(tag.len() as u32).to_le_bytes());
    h.update(tag);
    h.update(&(val.len() as u64).to_le_bytes());
    h.update(val);
}

#[allow(clippy::too_many_arguments)]
fn framed_blob_b3(
    kind_tag: &[u8],
    rel_path: &str,
    partition: &str,
    content_blake3: &str,
    body_fp: &str,
    file_resolution_fp: &str,
    resolution_fp: &str,
    parse_status: &str,
    completeness: &str,
    payload: &[u8],
) -> String {
    let mut h = blake3::Hasher::new();
    frame_part_b3(&mut h, b"KIND", kind_tag);
    frame_part_b3(&mut h, b"PATH", rel_path.as_bytes());
    frame_part_b3(&mut h, b"PART", partition.as_bytes());
    frame_part_b3(&mut h, b"CBLK", content_blake3.as_bytes());
    frame_part_b3(&mut h, b"BFP", body_fp.as_bytes());
    frame_part_b3(&mut h, b"FRFP", file_resolution_fp.as_bytes());
    frame_part_b3(&mut h, b"RFP", resolution_fp.as_bytes());
    frame_part_b3(&mut h, b"PSTS", parse_status.as_bytes());
    frame_part_b3(&mut h, b"COMP", completeness.as_bytes());
    frame_part_b3(&mut h, b"DATA", payload);
    hex::encode(h.finalize().as_bytes())
}

fn write_ws_file(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, content).unwrap();
}

fn load_single_cached_row(
    layout: &GraphWorktreeLayout,
    rel_path: &str,
) -> priornoesis_storage::CachedFileRow {
    let mut lock = WorktreeCacheBuildLock::open(layout).unwrap();
    let guard = lock.acquire().unwrap();
    let db = IrCacheDb::open_existing(layout, IrCacheLimits::default(), &guard)
        .unwrap()
        .unwrap();
    db.load_snapshot_v2()
        .unwrap()
        .unwrap()
        .files
        .into_iter()
        .find(|r| r.rel_path == rel_path)
        .unwrap()
}

fn run_sqlite(db_path: &Path, sql: &str, args: &[String]) {
    let out = Command::new("python3")
        .arg("-c")
        .arg("import sqlite3, sys; db=sqlite3.connect(sys.argv[1]); sql=sys.argv[2]; vals=[bytes.fromhex(a[4:]) if a.startswith('HEX:') else a for a in sys.argv[3:]]; db.execute(sql, vals); db.commit(); db.close()")
        .arg(db_path)
        .arg(sql)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "sqlite script failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn d2_compat_01_old_v1_ir_rejected_before_dto_decode() {
    // 1A: Old IR_CODEC_VERSION=1 metadata with undecodable DTO payload bytes must yield
    // IncompatibleReset BEFORE payload/DTO decoding (never CorruptReset).
    {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws_codec1");
        let graphs = tmp.path().join("gr_codec1");
        write_ws_file(&ws, "src/lib.rs", "pub fn f() -> i32 { 1 }\n");
        let lay = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        let compat = IrCacheCompatKey::current_default_for_layout(&lay);
        let wb = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        IrCache::persist_workspace_snapshot_for_test(
            &lay,
            &compat,
            &wb,
            1,
            "00000000000000000000000000000000",
            IrCacheLimits::default(),
        )
        .unwrap();

        let garbage = b"INCOMPATIBLE_V1_GARBAGE_NEVER_DECODE_ME";
        let row = load_single_cached_row(&lay, "src/lib.rs");
        let bad_b3 = framed_blob_b3(
            b"PARSED",
            &row.rel_path,
            &row.partition,
            &row.content_blake3,
            &row.body_fp,
            &row.file_resolution_fp,
            &row.resolution_fp,
            &row.parse_status,
            &row.resolution_completeness,
            garbage,
        );
        run_sqlite(
            &lay.ir_cache_file,
            "UPDATE cached_files SET parsed_payload = ?, parsed_payload_blake3 = ? WHERE rel_path = ?",
            &[
                format!("HEX:{}", hex::encode(garbage)),
                bad_b3,
                "src/lib.rs".to_string(),
            ],
        );
        run_sqlite(
            &lay.ir_cache_file,
            "UPDATE cache_meta SET ir_codec_version = 1",
            &[],
        );

        let (hopt, outcome, reset_count) =
            IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default())
                .unwrap();
        assert!(hopt.is_none());
        assert_eq!(outcome, CacheLoadOutcome::IncompatibleReset);
        assert!(reset_count >= 1);
    }

    // 1B: JAVA_IR_CACHE_FORMAT_VER=1 header with undecodable DTO body must trigger IncompatibleReset
    // BEFORE DTO decode.
    {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws_java_v1");
        let graphs = tmp.path().join("gr_java_v1");
        write_ws_file(&ws, "src/App.java", "public class App { int run() { return 1; } }\n");
        let lay = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        let compat = IrCacheCompatKey::current_default_for_layout(&lay);
        let wb = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        IrCache::persist_workspace_snapshot_for_test(
            &lay,
            &compat,
            &wb,
            1,
            "11111111111111111111111111111111",
            IrCacheLimits::default(),
        )
        .unwrap();

        let row = load_single_cached_row(&lay, "src/App.java");
        let mut old_jirv = Vec::new();
        old_jirv.extend_from_slice(b"JIRV\0\0\0\0");
        old_jirv.extend_from_slice(&1u32.to_le_bytes());
        old_jirv.extend_from_slice(b"LEGACY_JAVA_V1_BODY_DO_NOT_DECODE");
        let b3 = framed_blob_b3(
            b"PARSED",
            &row.rel_path,
            &row.partition,
            &row.content_blake3,
            &row.body_fp,
            &row.file_resolution_fp,
            &row.resolution_fp,
            &row.parse_status,
            &row.resolution_completeness,
            &old_jirv,
        );
        run_sqlite(
            &lay.ir_cache_file,
            "UPDATE cached_files SET parsed_payload = ?, parsed_payload_blake3 = ? WHERE rel_path = ?",
            &[
                format!("HEX:{}", hex::encode(&old_jirv)),
                b3,
                "src/App.java".to_string(),
            ],
        );

        let (hopt, outcome, reset_count) =
            IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default())
                .unwrap();
        assert!(hopt.is_none());
        assert_eq!(outcome, CacheLoadOutcome::IncompatibleReset);
        assert!(reset_count >= 1);
    }

    // 1C: SW_IR_CACHE_FORMAT_VER=1 uniformly old SWIRV framing with undecodable DTO body must
    // trigger IncompatibleReset BEFORE DTO decode.
    {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws_sw_v1");
        let graphs = tmp.path().join("gr_sw_v1");
        write_ws_file(&ws, "Sources/A.swift", "public func swf() -> Int { 1 }\n");
        let lay = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        let compat = IrCacheCompatKey::current_default_for_layout(&lay);
        let wb = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        IrCache::persist_workspace_snapshot_for_test(
            &lay,
            &compat,
            &wb,
            1,
            "22222222222222222222222222222222",
            IrCacheLimits::default(),
        )
        .unwrap();

        let row = load_single_cached_row(&lay, "Sources/A.swift");
        let mut old_p = row.parsed_payload[..24].to_vec();
        old_p[8..12].copy_from_slice(&1u32.to_le_bytes());
        old_p.extend_from_slice(b"LEGACY_SWIFT_V1_PARSED_GARBAGE");
        let mut old_r = row.resolved_payload[..24].to_vec();
        old_r[8..12].copy_from_slice(&1u32.to_le_bytes());
        old_r.extend_from_slice(b"LEGACY_SWIFT_V1_RESOLVED_GARBAGE");

        let p_b3 = framed_blob_b3(
            b"PARSED",
            &row.rel_path,
            &row.partition,
            &row.content_blake3,
            &row.body_fp,
            &row.file_resolution_fp,
            &row.resolution_fp,
            &row.parse_status,
            &row.resolution_completeness,
            &old_p,
        );
        let r_b3 = framed_blob_b3(
            b"RESOLVED",
            &row.rel_path,
            &row.partition,
            &row.content_blake3,
            &row.body_fp,
            &row.file_resolution_fp,
            &row.resolution_fp,
            &row.parse_status,
            &row.resolution_completeness,
            &old_r,
        );
        run_sqlite(
            &lay.ir_cache_file,
            "UPDATE cached_files SET parsed_payload = ?, parsed_payload_blake3 = ?, resolved_payload = ?, resolved_payload_blake3 = ? WHERE rel_path = ?",
            &[
                format!("HEX:{}", hex::encode(&old_p)),
                p_b3,
                format!("HEX:{}", hex::encode(&old_r)),
                r_b3,
                "Sources/A.swift".to_string(),
            ],
        );

        let (hopt, outcome, reset_count) =
            IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default())
                .unwrap();
        assert!(hopt.is_none());
        assert_eq!(outcome, CacheLoadOutcome::IncompatibleReset);
        assert!(reset_count >= 1);
    }
}

#[test]
fn d2_compat_02_03_old_v5_csr_blocked_and_current_v6_reused_without_deletion() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws_v5_to_v6");
    let graphs = tmp.path().join("graphs");
    write_ws_file(&ws, "src/lib.rs", "pub mod helper;\npub fn top() -> i32 { helper::v() }\n");
    write_ws_file(&ws, "src/helper.rs", "pub fn v() -> i32 { 42 }\n");

    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    layout.ensure_dirs().unwrap();

    // Plant a constructed v5 CSR fixture (compiled by the current builder and assigned
    // builder_semantics_ver == 5) with EXACT live dirty_sig so ONLY version mismatch blocks reuse.
    let scan = scan_workspace_worktree_with_options(&ws, &ScanHooks::default(), ScanOptions::default())
        .unwrap();
    let full = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    let meta = CsrHeaderMetadata {
        generation_id: 1,
        git_oid_len: scan.digest.git_oid_len,
        git_head_oid: scan.digest.git_head_oid,
        dirty_sig: scan.digest.dirty_sig,
        built_at_unix: 1_764_096_000,
    };
    let snap_v5 = compile_graph_ir_to_csr(full.graph(), meta).unwrap();
    let (bytes_v5, hdr_v5) = serialize_framed_snapshot(&snap_v5).unwrap();
    let snap1 = layout.snapshot_path(1);
    fs::write(&snap1, &bytes_v5).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&snap1, fs::Permissions::from_mode(0o400)).unwrap();

    let manifest_v5 = GraphManifest {
        schema_version: 1,
        generation_id: 1,
        snapshot_file: "snapshots/gen-000001.jev".to_string(),
        format_version: JEVIDX_FORMAT_VERSION,
        abi_flags: CURRENT_ABI_FLAGS,
        builder_semantics_ver: 5,
        payload_blake3: hex::encode(hdr_v5.payload_blake3),
        git_oid_len: scan.digest.git_oid_len,
        git_head_oid_hex: hex::encode(&scan.digest.git_head_oid[..usize::from(scan.digest.git_oid_len)]),
        dirty_sig_hex: hex::encode(scan.digest.dirty_sig),
        built_at_unix: hdr_v5.built_at_unix,
        file_count: 2,
        node_count: full.graph().nodes.len() as u32,
        edge_count: full.graph().edges.len() as u32,
        ast_coverage_bps: hdr_v5.ast_coverage_bps,
    };
    fs::write(
        &layout.manifest_file,
        manifest_v5.to_bounded_json_bytes().unwrap(),
    )
    .unwrap();
    #[cfg(unix)]
    fs::set_permissions(&layout.manifest_file, fs::Permissions::from_mode(0o600)).unwrap();

    // First publish MUST NOT reuse v5 snapshot; must rebuild to gen-2 with v6.
    let res1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    match res1.outcome {
        PublishOutcome::Published { generation_id, manifest } => {
            assert_eq!(generation_id, 2);
            assert_eq!(manifest.builder_semantics_ver, CURRENT_BUILDER_SEMANTICS_VER);
            assert_eq!(CURRENT_BUILDER_SEMANTICS_VER, 9);
        }
        other => panic!("v5 CSR must not be reused; got {other:?}"),
    }

    // Second publish with unchanged worktree & NO manual cache deletion MUST reuse gen-2 v6.
    let res2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    match res2.outcome {
        PublishOutcome::ReusedExisting { generation_id, manifest } => {
            assert_eq!(generation_id, 2);
            assert_eq!(manifest.builder_semantics_ver, 9);
        }
        other => panic!("valid v6 CSR must be reused; got {other:?}"),
    }

    // Third publish after editing 1 file must hydrate warm v2 SQLite cache without deleting it.
    write_ws_file(&ws, "src/lib.rs", "pub mod helper;\npub fn top() -> i32 { helper::v() + 1 }\n");
    let res3 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(
        res3.outcome,
        PublishOutcome::Published {
            generation_id: 3,
            ..
        }
    ));
    assert_eq!(res3.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert!(res3.cache_stats.cache_hits >= 1);
    assert_eq!(res3.cache_stats.files_reparsed, 1);
}

#[test]
fn d2_compat_04_cold_live_hydrated_post_edit_parity() {
    let mut srcs = BTreeMap::new();
    srcs.insert(
        "bin/lib.sh".to_string(),
        b"#!/usr/bin/env bash\nhelper() { echo 1; }\n".to_vec(),
    );
    srcs.insert(
        "bin/main.sh".to_string(),
        b"#!/usr/bin/env bash\nsource ./lib.sh\nhelper\n".to_vec(),
    );
    srcs.insert(
        "ts/a.ts".to_string(),
        b"export function ping(): number { return 1; }\n".to_vec(),
    );
    srcs.insert(
        "ts/b.ts".to_string(),
        b"import { ping } from './a';\nexport const f = () => ping();\n".to_vec(),
    );
    srcs.insert(
        "rs/src/lib.rs".to_string(),
        b"pub struct S;\nimpl S { pub fn go(&self) {} }\n".to_vec(),
    );
    srcs.insert(
        "java/A.java".to_string(),
        b"package p; public class A { void m() {} }\n".to_vec(),
    );
    srcs.insert(
        "kt/App.kt".to_string(),
        b"package k\nfun g() {}\nfun h() { g() }\n".to_vec(),
    );
    srcs.insert(
        "sw/S.swift".to_string(),
        b"public func swa() -> Int { 1 }\n".to_vec(),
    );
    srcs.insert(
        "cpp/u.cpp".to_string(),
        b"int cfn(int x) { return x; }\nint main() { return cfn(1); }\n".to_vec(),
    );
    srcs.insert(
        "cs/C.cs".to_string(),
        b"interface I {}\nclass C : I {}\n".to_vec(),
    );
    srcs.insert(
        "py/m.py".to_string(),
        b"def p() -> int:\n    return 1\n".to_vec(),
    );

    let manifests = BTreeMap::new();
    let mut live = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();

    // Persist into SQLite, hydrate from SQLite WITHOUT deleting caches, then apply identical post-hydration edit.
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws_parity");
    let graphs = tmp.path().join("gr_parity");
    fs::create_dir_all(&ws).unwrap();
    let lay = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let compat = IrCacheCompatKey::current_default_for_layout(&lay);
    IrCache::persist_workspace_snapshot_for_test(
        &lay,
        &compat,
        &live,
        1,
        "33333333333333333333333333333333",
        IrCacheLimits::default(),
    )
    .unwrap();
    let (hopt, outcome, _) =
        IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default())
            .unwrap();
    assert_eq!(outcome, CacheLoadOutcome::Hit);
    let mut hydrated = hopt.unwrap();
    assert_eq!(hydrated.graph(), live.graph());

    // Edit Bash provider (tests P2D-DEF-015.a/b/c) + TS/JS
    let mut upd = BTreeMap::new();
    upd.insert(
        "bin/lib.sh".to_string(),
        b"#!/usr/bin/env bash\nhelper() { helper_inner; }\nhelper_inner() { echo 2; }\n".to_vec(),
    );
    upd.insert(
        "ts/a.ts".to_string(),
        b"export function ping(): number { return 2; }\nexport function pong(): number { return ping(); }\n".to_vec(),
    );
    srcs.extend(upd.clone());
    let cold_after =
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();

    live.apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    hydrated
        .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();

    assert_eq!(live.graph(), cold_after.graph());
    assert_eq!(hydrated.graph(), cold_after.graph());
}

#[test]
fn d2_compat_05_swift_sw_b_e1_four_way_framing_matrix() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws_sw_e1");
    let graphs = tmp.path().join("gr_sw_e1");
    let src = "private func e1() -> Int { 9 }\n";
    write_ws_file(&ws, "E1.swift", src);
    let lay = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let compat = IrCacheCompatKey::current_default_for_layout(&lay);
    let wb = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();

    let patch_ver = |payload: &[u8], ver: u32| {
        let mut out = payload.to_vec();
        out[8..12].copy_from_slice(&ver.to_le_bytes());
        out
    };

    // 1. Uniformly current (2, 2) -> Hit
    IrCache::persist_workspace_snapshot_for_test(
        &lay,
        &compat,
        &wb,
        1,
        "44444444444444444444444444444444",
        IrCacheLimits::default(),
    )
    .unwrap();
    let row = load_single_cached_row(&lay, "E1.swift");
    assert_eq!(
        u32::from_le_bytes(row.parsed_payload[8..12].try_into().unwrap()),
        SW_IR_CACHE_FORMAT_VER
    );
    let (h, out, _) =
        IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default())
            .unwrap();
    assert_eq!(out, CacheLoadOutcome::Hit);
    assert_eq!(h.unwrap().graph(), wb.graph());

    // 2. Uniformly old (1, 1) -> IncompatibleReset
    let old_p = patch_ver(&row.parsed_payload, 1);
    let old_r = patch_ver(&row.resolved_payload, 1);
    let old_p_b3 = framed_blob_b3(
        b"PARSED",
        &row.rel_path,
        &row.partition,
        &row.content_blake3,
        &row.body_fp,
        &row.file_resolution_fp,
        &row.resolution_fp,
        &row.parse_status,
        &row.resolution_completeness,
        &old_p,
    );
    let old_r_b3 = framed_blob_b3(
        b"RESOLVED",
        &row.rel_path,
        &row.partition,
        &row.content_blake3,
        &row.body_fp,
        &row.file_resolution_fp,
        &row.resolution_fp,
        &row.parse_status,
        &row.resolution_completeness,
        &old_r,
    );
    run_sqlite(
        &lay.ir_cache_file,
        "UPDATE cached_files SET parsed_payload = ?, parsed_payload_blake3 = ?, resolved_payload = ?, resolved_payload_blake3 = ? WHERE rel_path = ?",
        &[
            format!("HEX:{}", hex::encode(&old_p)),
            old_p_b3.clone(),
            format!("HEX:{}", hex::encode(&old_r)),
            old_r_b3.clone(),
            "E1.swift".to_string(),
        ],
    );
    let (h, out, _) =
        IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default())
            .unwrap();
    assert!(h.is_none());
    assert_eq!(out, CacheLoadOutcome::IncompatibleReset);

    // 3. Mixed (1, 2) -> CorruptReset
    IrCache::persist_workspace_snapshot_for_test(
        &lay,
        &compat,
        &wb,
        2,
        "44444444444444444444444444444444",
        IrCacheLimits::default(),
    )
    .unwrap();
    run_sqlite(
        &lay.ir_cache_file,
        "UPDATE cached_files SET parsed_payload = ?, parsed_payload_blake3 = ? WHERE rel_path = ?",
        &[
            format!("HEX:{}", hex::encode(&old_p)),
            old_p_b3,
            "E1.swift".to_string(),
        ],
    );
    let (h, out, _) =
        IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default())
            .unwrap();
    assert!(h.is_none());
    assert_eq!(out, CacheLoadOutcome::CorruptReset);

    // 4. Mixed (2, 1) -> CorruptReset
    IrCache::persist_workspace_snapshot_for_test(
        &lay,
        &compat,
        &wb,
        3,
        "44444444444444444444444444444444",
        IrCacheLimits::default(),
    )
    .unwrap();
    run_sqlite(
        &lay.ir_cache_file,
        "UPDATE cached_files SET resolved_payload = ?, resolved_payload_blake3 = ? WHERE rel_path = ?",
        &[
            format!("HEX:{}", hex::encode(&old_r)),
            old_r_b3,
            "E1.swift".to_string(),
        ],
    );
    let (h, out, _) =
        IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default())
            .unwrap();
    assert!(h.is_none());
    assert_eq!(out, CacheLoadOutcome::CorruptReset);

    // 5. Malformed magic -> CorruptReset
    IrCache::persist_workspace_snapshot_for_test(
        &lay,
        &compat,
        &wb,
        4,
        "44444444444444444444444444444444",
        IrCacheLimits::default(),
    )
    .unwrap();
    let mut bad_mag = row.parsed_payload.clone();
    bad_mag[0..8].copy_from_slice(b"BADSWIRV");
    let bad_mag_b3 = framed_blob_b3(
        b"PARSED",
        &row.rel_path,
        &row.partition,
        &row.content_blake3,
        &row.body_fp,
        &row.file_resolution_fp,
        &row.resolution_fp,
        &row.parse_status,
        &row.resolution_completeness,
        &bad_mag,
    );
    run_sqlite(
        &lay.ir_cache_file,
        "UPDATE cached_files SET parsed_payload = ?, parsed_payload_blake3 = ? WHERE rel_path = ?",
        &[
            format!("HEX:{}", hex::encode(&bad_mag)),
            bad_mag_b3,
            "E1.swift".to_string(),
        ],
    );
    let (h, out, _) =
        IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default())
            .unwrap();
    assert!(h.is_none());
    assert_eq!(out, CacheLoadOutcome::CorruptReset);
}

#[test]
fn d2_compat_06_scanner_mask_gating_and_dirty_sig_invariance() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws_mask");
    write_ws_file(&ws, "app.py", "def ok():\n    return 1\n");
    write_ws_file(&ws, "Cargo.toml", "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n");
    write_ws_file(&ws, "package.json", "{\"name\": \"demo\"}\n");
    write_ws_file(&ws, "tsconfig.json", "{\"compilerOptions\": {}}\n");

    let py_only_opts = ScanOptions {
        enabled_langs_mask: LANG_MASK_PYTHON,
        ..ScanOptions::default()
    };
    let s1 = scan_workspace_worktree_with_options(&ws, &ScanHooks::default(), py_only_opts).unwrap();
    assert!(s1.sources.contains_key("app.py"));
    assert!(!s1.sources.contains_key("Cargo.toml") && !s1.manifests.contains_key("Cargo.toml"));
    assert!(!s1.manifests.contains_key("package.json"));
    assert!(!s1.manifests.contains_key("tsconfig.json"));

    // Mutate unenabled Rust & TS manifests; dirty_sig under LANG_MASK_PYTHON must stay invariant.
    write_ws_file(&ws, "Cargo.toml", "[package]\nname = \"changed\"\nversion = \"0.2.0\"\n");
    write_ws_file(&ws, "package.json", "{\"name\": \"changed\"}\n");
    write_ws_file(&ws, "tsconfig.json", "{\"compilerOptions\": {\"strict\": true}}\n");
    let s2 = scan_workspace_worktree_with_options(&ws, &ScanHooks::default(), py_only_opts).unwrap();
    assert_eq!(s1.digest.dirty_sig, s2.digest.dirty_sig);

    // Rust mask admits Cargo.toml only; TS/JS mask admits package.json + tsconfig.json only.
    let rs_opts = ScanOptions {
        enabled_langs_mask: LANG_MASK_RUST,
        ..ScanOptions::default()
    };
    let s_rs = scan_workspace_worktree_with_options(&ws, &ScanHooks::default(), rs_opts).unwrap();
    assert!(s_rs.manifests.contains_key("Cargo.toml"));
    assert!(!s_rs.manifests.contains_key("package.json"));

    let ts_opts = ScanOptions {
        enabled_langs_mask: LANG_MASK_TYPESCRIPT | LANG_MASK_JAVASCRIPT,
        ..ScanOptions::default()
    };
    let s_ts = scan_workspace_worktree_with_options(&ws, &ScanHooks::default(), ts_opts).unwrap();
    assert!(s_ts.manifests.contains_key("package.json"));
    assert!(s_ts.manifests.contains_key("tsconfig.json"));
    assert!(!s_ts.manifests.contains_key("Cargo.toml"));
}

#[test]
fn d2_compat_07_preserved_versions_epochs_and_ast_v2_stability() {
    // 4 Authorized Compatibility Bumps
    assert_eq!(CURRENT_BUILDER_SEMANTICS_VER, 9);
    assert_eq!(IR_CODEC_VERSION, 2);
    assert_eq!(JAVA_IR_CACHE_FORMAT_VER, 2);
    assert_eq!(SW_IR_CACHE_FORMAT_VER, 2);

    // Preserved Unchanged Format/Semantics Versions
    assert_eq!(AST_V2_NORMALIZER_VER, 1);
    assert_eq!(KT_IR_CACHE_FORMAT_VER, 1);
    assert_eq!(CPP_IR_CACHE_FORMAT_VER, 2);
    assert_eq!(GO_SEMANTICS_COMPAT_VER, 5);
    assert_eq!(JAVA_SEMANTICS_COMPAT_VER, 1);
    assert_eq!(CSHARP_SEMANTICS_COMPAT_VER, 1);
    assert_eq!(C_SEMANTICS_COMPAT_VER, 3);
    assert_eq!(CPP_SEMANTICS_COMPAT_VER, 3);
    assert_eq!(BASH_SEMANTICS_COMPAT_VER, 1);
    assert_eq!(KOTLIN_SEMANTICS_COMPAT_VER, 1);
    assert_eq!(SWIFT_SEMANTICS_COMPAT_VER, 1);

    // All 12 grammar epochs unchanged
    assert_eq!(PYTHON_GRAMMAR_EPOCH, 1);
    assert_eq!(TYPESCRIPT_GRAMMAR_EPOCH, 1);
    assert_eq!(JAVASCRIPT_GRAMMAR_EPOCH, 1);
    assert_eq!(RUST_GRAMMAR_EPOCH, 1);
    assert_eq!(GO_GRAMMAR_EPOCH, 1);
    assert_eq!(JAVA_GRAMMAR_EPOCH, 1);
    assert_eq!(CSHARP_GRAMMAR_EPOCH, 1);
    assert_eq!(C_GRAMMAR_EPOCH, 1);
    assert_eq!(CPP_GRAMMAR_EPOCH, 1);
    assert_eq!(BASH_GRAMMAR_EPOCH, 1);
    assert_eq!(KOTLIN_GRAMMAR_EPOCH, 1);
    assert_eq!(SWIFT_GRAMMAR_EPOCH, 1);
}

#[test]
fn d2_compat_08_publish_apply_failure_disk_reset_and_csr_module_presence() {
    // P2D-DEF-012.a: Recognized code FileKinds missing a module node fail CSR validation.
    for (rel, lang, cg) in [
        ("src/App.java", "java", "java_ast_v2_cross_file"),
        ("bin/run.sh", "bash", "bash_ast_v2_cross_file"),
        ("src/mod.cpp", "cpp", "cpp_ast_v2_cross_file"),
        ("src/App.kt", "kotlin", "kotlin_ast_v2_cross_file"),
        ("Sources/App.swift", "swift", "swift_ast_v2_same_file"),
    ] {
        let mut ir = GraphIr::default();
        ir.files.insert(
            rel.to_string(),
            FileIrSummary {
                rel_path: rel.to_string(),
                module_name: "m".to_string(),
                content_blake3: "deadbeef".to_string(),
                body_fp: "bfp".to_string(),
                resolution_fp: "rfp".to_string(),
                resolution_completeness: IrResolutionCompleteness::Complete,
                has_wildcard_import: false,
                parse_error_count: 0,
                capability: FileCapability {
                    language: lang.to_string(),
                    analysis_tier: 1,
                    parse_status: "ok".to_string(),
                    symbol_resolution: "ast_v2_local".to_string(),
                    call_graph: cg.to_string(),
                    unresolved_references: 0,
                },
            },
        );
        ir.nodes.insert(
            format!("{rel}::sym#function"),
            IrNode {
                canonical_key: format!("{rel}::sym#function"),
                file_path: rel.to_string(),
                module_name: "m".to_string(),
                container: None,
                name: "sym".to_string(),
                qualified_name: "sym".to_string(),
                kind: "function".to_string(),
                start_line: 1,
                end_line: 1,
                identity_kind: NodeIdentityKind::Symbol,
                identity_stability: IrIdentityStability::DurableCanonical,
                has_parse_error: false,
                ast_v2_fp: Some("abc".to_string()),
                resolution_fp: "rfp".to_string(),
                docstring: None,
            }.into(),
        );
        let meta = CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_764_096_000,
        };
        let snap = compile_graph_ir_to_csr(&ir, meta).unwrap();
        let (bytes, _) = serialize_framed_snapshot(&snap).unwrap();
        let err = match validate_framed_snapshot(&bytes, None) {
            Err(e) => e,
            Ok(_) => panic!("expected missing module node error for {rel}"),
        };
        assert!(
            format!("{err}").contains("has 0 module nodes"),
            "unexpected err for {rel}: {err}"
        );
    }

    // P2D-DEF-012.b: Errored Kotlin and Swift files always emit <module>#module DurableCanonical node.
    let bad_src = b"fun @@@ broken { {\n".to_vec();
    let kt_ext = extract_kotlin_file("src/Bad.kt", &bad_src);
    assert!(matches!(
        kt_ext.parse_status,
        KotlinParseStatus::PartialError | KotlinParseStatus::Failed
    ));
    let mut kt_map = BTreeMap::new();
    kt_map.insert("src/Bad.kt".to_string(), bad_src);
    let kt_wb = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&kt_map, &BTreeMap::new())
        .unwrap();
    let kt_mod = kt_wb
        .graph()
        .nodes
        .values()
        .find(|n| n.file_path == "src/Bad.kt" && n.identity_kind == NodeIdentityKind::Module)
        .expect("Kotlin errored file must emit module node");
    assert_eq!(kt_mod.identity_stability, IrIdentityStability::DurableCanonical);
    assert!(kt_mod.ast_v2_fp.is_none());

    let bad_sw = b"func @@@ broken { {\n".to_vec();
    let sw_ext = extract_swift_file("Sources/Bad.swift", &bad_sw);
    assert!(matches!(
        sw_ext.parse_status,
        SwiftParseStatus::PartialError | SwiftParseStatus::Failed
    ));
    let mut sw_map = BTreeMap::new();
    sw_map.insert("Sources/Bad.swift".to_string(), bad_sw);
    let sw_wb = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&sw_map, &BTreeMap::new())
        .unwrap();
    let sw_mod = sw_wb
        .graph()
        .nodes
        .values()
        .find(|n| n.file_path == "Sources/Bad.swift" && n.identity_kind == NodeIdentityKind::Module)
        .expect("Swift errored file must emit module node");
    assert_eq!(sw_mod.identity_stability, IrIdentityStability::DurableCanonical);
    assert!(sw_mod.ast_v2_fp.is_none());

    // Hydration decoding failure regression control (reclassified from P2D-DEF-013.b):
    // corrupted resolved_payload fails inside IrCache::load_and_hydrate (Codec -> CorruptReset),
    // resets SQLite DB on disk, rebuilds gen-2, and supports warm Hit reuse on subsequent edit.
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws_reset");
    let graphs = tmp.path().join("gr_reset");
    write_ws_file(&ws, "src/lib.rs", "pub fn x() -> i32 { 1 }\n");
    write_ws_file(&ws, "src/helper.rs", "pub fn h() -> i32 { 10 }\n");
    let res1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(res1.outcome, PublishOutcome::Published { generation_id: 1, .. }));

    let lay = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let bad_payload = b"CORRUPTED_POST_HYDRATION_BLOB";
    let row = load_single_cached_row(&lay, "src/lib.rs");
    let b3 = framed_blob_b3(
        b"RESOLVED",
        &row.rel_path,
        &row.partition,
        &row.content_blake3,
        &row.body_fp,
        &row.file_resolution_fp,
        &row.resolution_fp,
        &row.parse_status,
        &row.resolution_completeness,
        bad_payload,
    );
    run_sqlite(
        &lay.ir_cache_file,
        "UPDATE cached_files SET resolved_payload = ?, resolved_payload_blake3 = ? WHERE rel_path = ?",
        &[
            format!("HEX:{}", hex::encode(bad_payload)),
            b3,
            "src/lib.rs".to_string(),
        ],
    );
    write_ws_file(&ws, "src/lib.rs", "pub fn x() -> i32 { 2 }\n");
    let res2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert_eq!(res2.cache_stats.load_outcome, CacheLoadOutcome::CorruptReset);
    assert!(res2.cache_stats.reset_count >= 1);
    assert!(matches!(res2.outcome, PublishOutcome::Published { generation_id: 2, .. }));

    // Subsequent edit after reset hits the rebuilt v2 SQLite cache without reset.
    write_ws_file(&ws, "src/lib.rs", "pub fn x() -> i32 { 3 }\n");
    let res3 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert_eq!(res3.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(res3.cache_stats.reset_count, 0);
    assert!(matches!(res3.outcome, PublishOutcome::Published { generation_id: 3, .. }));
}

#[test]
fn d2_sem_cpp_c_controls() {
    // P2D-DEF-001.a C++ overload caller attribution + P2D-DEF-005.c + P2D-DEF-016.a/c
    let mut srcs = BTreeMap::new();
    srcs.insert(
        "inc/h.hpp".to_string(),
        b"#pragma once\nint target_a();\nint target_b();\nint hdr_calls() { return target_a(); }\n".to_vec(),
    );
    srcs.insert(
        "src/main.cpp".to_string(),
        b"#include \"../inc/h.hpp\"\nint target_a() { return 1; }\nint target_b() { return 2; }\nvoid f(int x) { target_a(); }\nvoid f(double x) { target_b(); }\ntypedef int (*fn_t)();\nfn_t get_fn() { return target_a; }\nvoid indirect_call() { (get_fn())(); }\n".to_vec(),
    );
    srcs.insert(
        "src/dup_struct.cpp".to_string(),
        b"struct OrdBase { int a; };\nstruct Sub : OrdBase {};\nstruct OrdBase { int b; };\n"
            .to_vec(),
    );
    srcs.insert(
        "src/bad.cpp".to_string(),
        b"}}}}((((\n".to_vec(),
    );
    // P2D-DEF-016.b header-included definition across multiple C translation units
    srcs.insert(
        "c/shared_hdr.h".to_string(),
        b"void dup_hdr_def(void) {}\n".to_vec(),
    );
    srcs.insert(
        "c/tu1.c".to_string(),
        b"#include \"shared_hdr.h\"\nvoid u1(void) { dup_hdr_def(); }\n".to_vec(),
    );
    srcs.insert(
        "c/main.c".to_string(),
        b"#include \"shared_hdr.h\"\nstatic int idx(void) { return 0; }\nstatic void (*tbl[1])(void);\nvoid c_caller(void) { tbl[idx()](); dup_hdr_def(); }\n".to_vec(),
    );

    let wb = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new())
        .unwrap();
    let g = wb.graph();

    // 001.a: overload callers attributed distinctly
    let call_a = g.edges.iter().find(|e| e.dst.contains("target_a") && e.src.contains("f")).unwrap();
    let call_b = g.edges.iter().find(|e| e.dst.contains("target_b") && e.src.contains("f")).unwrap();
    assert_ne!(call_a.src, call_b.src);

    // 002.a/b: C++ Error maps to "failed" while PartialError stays distinct
    assert_eq!(CppParseStatus::Error.as_str(), "failed");
    assert_eq!(CppParseStatus::PartialError.as_str(), "partial_error");
    assert_eq!(CppParseStatus::Unavailable.as_str(), "unavailable");
    let bad_cap = &g.files["src/bad.cpp"].capability;
    assert!(matches!(bad_cap.parse_status.as_str(), "partial_error" | "failed"));

    // 005.c: Extracted edge to SnapshotOrdinalOnly target withheld with SnapshotOrdinalOnlyTarget
    assert!(!g.edges.iter().any(|e| {
        e.provenance.site_file == "src/dup_struct.cpp"
            && e.relation == RelationKind::Inherits
            && e.confidence == Confidence::Extracted
    }));
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "src/dup_struct.cpp"
            && matches!(u.reason, UnresolvedRefReason::SnapshotOrdinalOnlyTarget { .. })
    }));

    // 016.a: inner call get_fn() inside (get_fn())() in C++ and idx() inside tbl[idx()]() in C
    assert!(g.edges.iter().any(|e| e.src.contains("indirect_call") && e.dst.contains("get_fn")));
    assert!(g.edges.iter().any(|e| e.src.contains("c_caller") && e.dst.contains("idx")));

    // 016.c: CppGraphBuilder header deps includes includer TU root
    let mut cpp_srcs = BTreeMap::new();
    cpp_srcs.insert("inc/h.hpp".to_string(), srcs["inc/h.hpp"].clone());
    cpp_srcs.insert("src/main.cpp".to_string(), srcs["src/main.cpp"].clone());
    let cb = CppGraphBuilder::build_from_sources(&cpp_srcs);
    assert!(cb.graph().dependencies.forward_deps["inc/h.hpp"].contains("src/main.cpp"));

    // 016.b: duplicate header-included definition yields UnsupportedBuildConfig
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "c/main.c"
            && u.raw_target == "dup_hdr_def"
            && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
    }));
}

#[test]
fn d2_sem_java_go_csharp_controls() {
    let mut srcs = BTreeMap::new();
    // P2D-DEF-003.a + 014.a/b/c/d1/d2/d3
    srcs.insert(
        "java/Base.java".to_string(),
        b"package j;\npublic sealed class Base permits Sub {\n  void m() {}\n}\n".to_vec(),
    );
    srcs.insert(
        "java/Sub.java".to_string(),
        b"package j;\npublic final class Sub extends Base {\n  @Override void m() { super.m(); }\n}\n".to_vec(),
    );
    srcs.insert(
        "java/PrivCtor.java".to_string(),
        b"package j;\npublic class PrivCtor { private PrivCtor() {} }\n".to_vec(),
    );
    srcs.insert(
        "java/User.java".to_string(),
        b"package j;\npublic class User<T> {\n  static class Inner { void f(T param) {} }\n  void mk() { new PrivCtor(); }\n}\n".to_vec(),
    );
    srcs.insert(
        "java/Err.java".to_string(),
        b"package j; public class Err { int f() { return ; }\n".to_vec(),
    );
    // P2D-DEF-018.go
    srcs.insert(
        "go/main.go".to_string(),
        b"package main\ntype error struct{}\nfunc g(e error) {}\nfunc main() {}\n".to_vec(),
    );
    // P2D-DEF-018.cs_heritage + cs_parse_status
    srcs.insert(
        "cs/App.cs".to_string(),
        b"interface IBase {}\ninterface IDerived : IBase {}\nclass Impl : IBase {}\nclass Child : Impl, IDerived {}\n".to_vec(),
    );
    srcs.insert(
        "cs/Bad.cs".to_string(),
        b"class @@@ { {\n".to_vec(),
    );

    let wb = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new())
        .unwrap();
    let g = wb.graph();

    // Java SQLite hydration round-trip fidelity (P2D-DEF-003.a)
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws_j");
    let gr = tmp.path().join("gr_j");
    fs::create_dir_all(&ws).unwrap();
    let lay = GraphPublisher::layout_for_worktree(&ws, &gr).unwrap();
    let compat = IrCacheCompatKey::current_default_for_layout(&lay);
    IrCache::persist_workspace_snapshot_for_test(
        &lay,
        &compat,
        &wb,
        1,
        "55555555555555555555555555555555",
        IrCacheLimits::default(),
    )
    .unwrap();
    let (hopt, out, _) =
        IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default())
            .unwrap();
    assert_eq!(out, CacheLoadOutcome::Hit);
    assert_eq!(hopt.unwrap().graph(), g);

    // 003.a: SuperMethodDispatch in Java stays Inferred across hydration
    assert!(g.edges.iter().any(|e| {
        e.provenance.site_file == "java/Sub.java"
            && e.provenance.kind == EdgeProvenanceKind::SuperMethodDispatch
            && e.confidence == Confidence::Inferred
    }));

    // 014.a: permits does not create Base -> Sub inheritance edge
    assert!(!g.edges.iter().any(|e| {
        e.provenance.site_file == "java/Base.java" && e.relation == RelationKind::Inherits
    }));

    // 014.c: new PrivCtor() emits UnresolvedReference rather than implicit constructor fallback
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "java/User.java"
            && u.raw_target.contains("PrivCtor")
            && u.reason == UnresolvedRefReason::SymbolNotFoundInModule
    }));

    // 014.d2 (reclassified UNPROVEN -> restored historical value 2) & 014.d3 (ConservativeApproximate on syntax errors):
    assert_eq!(g.files["java/Base.java"].capability.analysis_tier, 2);
    assert_eq!(
        g.files["java/Err.java"].resolution_completeness,
        IrResolutionCompleteness::ConservativeApproximate
    );

    // 018.go: Go shadowed predeclared `type error struct{}` referenced by `func g(e error)`
    assert!(g.edges.iter().any(|e| {
        e.provenance.site_file == "go/main.go" && e.src.contains("g") && e.dst.contains("error")
    }));

    // 018.cs_heritage: interface extends -> InterfaceExtends, class:iface -> ImplementsInterface, class:class -> ExplicitClassBase
    assert!(g.edges.iter().any(|e| {
        e.provenance.site_file == "cs/App.cs"
            && e.src.contains("IDerived")
            && e.provenance.kind == EdgeProvenanceKind::InterfaceExtends
    }));
    assert!(g.edges.iter().any(|e| {
        e.provenance.site_file == "cs/App.cs"
            && e.src.contains("Impl")
            && e.provenance.kind == EdgeProvenanceKind::ImplementsInterface
    }));
    assert!(g.edges.iter().any(|e| {
        e.provenance.site_file == "cs/App.cs"
            && e.src.contains("Child")
            && e.dst.contains("Impl")
            && e.provenance.kind == EdgeProvenanceKind::ExplicitClassBase
    }));

    // 018.cs_parse_status: Failed C# parse emits "failed" + "unavailable"
    assert_eq!(g.files["cs/Bad.cs"].capability.parse_status, "failed");
    assert_eq!(
        g.files["cs/Bad.cs"].capability.symbol_resolution,
        "unavailable"
    );

    // 014.d1: JavaGraphBuilder incremental report counters accurately populated
    let mut j_srcs = BTreeMap::new();
    j_srcs.insert("a/A.java".to_string(), b"package pkg_a; public class A { void f() {} }\n".to_vec());
    j_srcs.insert("b/B.java".to_string(), b"package pkg_b; public class B { void g() {} }\n".to_vec());
    let mut jb = JavaGraphBuilder::build_full_from_map(&j_srcs).unwrap();
    let mut j_upd = BTreeMap::new();
    j_upd.insert("a/A.java".to_string(), b"package pkg_a; public class A { int f() { return 1; } }\n".to_vec());
    let jrep = jb
        .apply_changes(&j_upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert_eq!(jrep.reparsed_files.len(), 1);
    assert!(jrep.unchanged_reused_files.contains("b/B.java"));
    assert_eq!(jb.graph().files["a/A.java"].capability.analysis_tier, 2);
    assert_eq!(jb.graph().files["b/B.java"].capability.analysis_tier, 2);
}

#[test]
fn d2_sem_ts_js_controls() {
    let mut srcs = BTreeMap::new();
    srcs.insert(
        "ts/def.ts".to_string(),
        b"export function helper() { return 1; }\nexport default function localOnly() { return helper(); }\nexport const arrow = (x: number) => helper();\nexport const ClsExpr = class { run() { return helper(); } };\nexport class Box { ping() {} }\nexport class Svc { work(a: Box): void { a.ping(); } }\n".to_vec(),
    );
    srcs.insert(
        "ts/imp_bad.ts".to_string(),
        b"import { localOnly } from './def';\nexport function u() { return localOnly(); }\n".to_vec(),
    );
    srcs.insert(
        "ts/imp_good.ts".to_string(),
        b"import d, { arrow, ClsExpr, Box } from './def';\nconst makeBox = () => new Box();\nconst typed: Box = unknownVal;\nexport function useAll() { const b = makeBox(); b.ping(); typed.ping(); return [d(), arrow(1), new ClsExpr().run()]; }\n".to_vec(),
    );
    srcs.insert(
        "ts/ov.ts".to_string(),
        b"export function target() {}\nexport function ov(a: string): void;\nexport function ov(a: number): void;\nexport function ov(a: string | number): void { target(); }\n".to_vec(),
    );
    srcs.insert("ts/cyc_a.ts".to_string(), b"export { foo } from './cyc_b';\n".to_vec());
    srcs.insert("ts/cyc_b.ts".to_string(), b"export { foo } from './cyc_a';\n".to_vec());
    srcs.insert("ts/cyc_use.ts".to_string(), b"import { foo } from './cyc_a';\nexport const z = foo;\n".to_vec());
    srcs.insert(
        "ts/cjs_use.js".to_string(),
        b"const { helper: aliasFn } = require('./def');\nfunction go() { return aliasFn(); }\nmodule.exports = { go };\n".to_vec(),
    );
    srcs.insert("ts/bad.ts".to_string(), b"function @@@ { {\n".to_vec());

    let wb = TsJsGraphBuilder::build_full_from_map(&srcs).unwrap();
    let g = wb.graph();

    // 007.a1: import { localOnly } from './def' MUST fail
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "ts/imp_bad.ts"
            && u.raw_target.contains("localOnly")
            && u.reason == UnresolvedRefReason::SymbolNotFoundInModule
    }));
    // 007.b1/b2 & 020.d/e/f
    assert!(g.edges.iter().any(|e| {
        e.provenance.site_file == "ts/def.ts" && e.src.contains("arrow") && e.dst.contains("helper")
    }));
    assert!(g.edges.iter().any(|e| {
        e.provenance.site_file == "ts/def.ts" && e.src.contains("run") && e.dst.contains("helper")
    }));
    assert!(g.edges.iter().any(|e| {
        e.provenance.site_file == "ts/def.ts"
            && e.dst.contains("ping")
            && e.provenance.kind == EdgeProvenanceKind::TypeAnnotationMethodDispatch
            && e.confidence == Confidence::Inferred
    }));
    assert!(g.edges.iter().any(|e| {
        e.provenance.site_file == "ts/imp_good.ts"
            && e.dst.contains("ping")
            && e.provenance.kind == EdgeProvenanceKind::TypeAnnotationMethodDispatch
            && e.confidence == Confidence::Inferred
    }));
    // 007.c: overload impl call target() attributed to ov implementation, not overload_decl
    assert!(g.edges.iter().any(|e| {
        e.provenance.site_file == "ts/ov.ts" && e.src.contains("ov") && e.dst.contains("target")
    }));
    // 007.d2: cycle emits ReExportCycle while preserving ImportsFrom module edge
    assert!(g.unresolved_references.iter().any(|u| u.reason == UnresolvedRefReason::ReExportCycle));
    assert!(g.edges.iter().any(|e| {
        e.provenance.site_file == "ts/cyc_a.ts" && e.relation == RelationKind::ImportsFrom
    }));
    // 020.b: CJS destructured alias resolved
    assert!(g.edges.iter().any(|e| {
        e.provenance.site_file == "ts/cjs_use.js" && e.dst.contains("helper")
    }));
    // 018: Failed TS file has "failed" + "unavailable"
    assert_eq!(g.files["ts/bad.ts"].capability.parse_status, "failed");
    assert_eq!(g.files["ts/bad.ts"].capability.symbol_resolution, "unavailable");
}

#[test]
fn d2_sem_python_controls() {
    let mut srcs = BTreeMap::new();
    srcs.insert("pkg/__init__.py".to_string(), b"def init_fn():\n    return 1\n".to_vec());
    srcs.insert("pkg/sub.py".to_string(), b"def sub_fn():\n    return 2\n".to_vec());
    srcs.insert(
        "use_pkg.py".to_string(),
        b"import pkg.sub\n\ndef caller():\n    return pkg.sub.sub_fn() + pkg.init_fn()\n".to_vec(),
    );
    srcs.insert(
        "shadow_ret.py".to_string(),
        b"def len(x):\n    return x\n\nclass Box:\n    def ping(self):\n        return 1\n\ndef maybe_box(flag):\n    if flag:\n        return Box()\n    return None\n\ndef run(flag):\n    v = maybe_box(flag)\n    v.ping()\n    return len(v)\n".to_vec(),
    );

    let wb = PythonGraphBuilder::build_full_from_map(&srcs).unwrap();
    let g = wb.graph();

    assert!(g.edges.iter().any(|e| {
        e.provenance.site_file == "use_pkg.py" && e.dst.contains("sub_fn")
    }));
    assert!(g.edges.iter().any(|e| {
        e.provenance.site_file == "use_pkg.py" && e.dst.contains("init_fn")
    }));
    // 008.d: user `len` called
    assert!(g.edges.iter().any(|e| {
        e.provenance.site_file == "shadow_ret.py" && e.src.contains("run") && e.dst.contains("len")
    }));
    // 019.b: v.ping() MUST NOT resolve optimistically to Box.ping because maybe_box can return None
    assert!(!g.edges.iter().any(|e| {
        e.provenance.site_file == "shadow_ret.py" && e.src.contains("run") && e.dst.contains("Box.ping")
    }));
}

#[test]
fn d2_sem_rust_controls() {
    let mut srcs = BTreeMap::new();
    srcs.insert(
        "src/lib.rs".to_string(),
        b"pub mod outer;\npub struct Foo;\nimpl Foo {\n    pub fn ping(&self) {}\n    pub fn work(&self) { self.ping(); }\n}\nimpl<'ctx> Foo {\n    pub fn borrow_fn(&'ctx self) { let _x: &'ctx Foo = self; self.ping(); }\n}\n".to_vec(),
    );
    srcs.insert(
        "src/outer/inner.rs".to_string(),
        b"use super::parent_fn;\npub fn inner_go() { parent_fn(); }\n".to_vec(),
    );
    srcs.insert(
        "src/outer/gated.rs".to_string(),
        b"#![cfg(feature = \"enabled\")]\npub fn gated_fn() {}\n".to_vec(),
    );
    srcs.insert(
        "src/outer/mod.rs".to_string(),
        b"pub mod inner;\npub mod gated;\npub fn parent_fn() {}\n".to_vec(),
    );
    srcs.insert("src/bad.rs".to_string(), b"fn @@@ broken( { {\n".to_vec());

    let wb = RustGraphBuilder::build_full_from_map(&srcs).unwrap();
    let g = wb.graph();

    assert!(g.edges.iter().any(|e| e.src.contains("work") && e.dst.contains("ping")));
    assert!(g.edges.iter().any(|e| e.src.contains("borrow_fn") && e.dst.contains("ping")));
    assert!(g.edges.iter().any(|e| e.provenance.site_file == "src/outer/inner.rs" && e.dst.contains("parent_fn")));
    assert_eq!(g.files["src/bad.rs"].capability.parse_status, "failed");
    assert_eq!(g.files["src/bad.rs"].capability.symbol_resolution, "unavailable");

    // 017.r4: Conflicting module ownership (`mod dup;` in both lib.rs and main.rs) fails closed
    // with AmbiguousTarget rather than silent last-writer overwrite.
    let mut amb_srcs = BTreeMap::new();
    amb_srcs.insert("src/lib.rs".to_string(), b"pub mod dup;\npub fn lib_f() {}\n".to_vec());
    amb_srcs.insert("src/main.rs".to_string(), b"mod dup;\nfn main() {}\n".to_vec());
    amb_srcs.insert("src/dup.rs".to_string(), b"use super::lib_f;\npub fn d() { lib_f(); }\n".to_vec());
    let amb_wb = RustGraphBuilder::build_full_from_map(&amb_srcs).unwrap();
    assert!(amb_wb.graph().unresolved_references.iter().any(|u| {
        u.file == "src/dup.rs" && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
    }));
}

#[test]
fn d2_sem_kotlin_swift_controls() {
    let mut srcs = BTreeMap::new();
    srcs.insert(
        "src/main/kotlin/Vararg.kt".to_string(),
        b"package k\nfun takeVar(vararg x: Int) {}\nfun go() { takeVar(1, 2) }\n".to_vec(),
    );
    srcs.insert(
        "src/main/kotlin/Collision.kt".to_string(),
        b"package c\nfun dup() {}\nfun dup() {}\nfun caller() { dup() }\n".to_vec(),
    );
    srcs.insert(
        "src/main/kotlin/TopSuper.kt".to_string(),
        b"package ts\nfun badSuper() { super.m() }\nopen class Base(x: Int)\nclass Sub : Base(1) {}\n".to_vec(),
    );
    srcs.insert(
        "sw/Shadow.swift".to_string(),
        b"func outerTarget() -> Int { return 1 }\nfunc wrap() -> Int {\n    let x = outerTarget()\n    func outerTarget() -> Int { return 2 }\n    return x\n}\n".to_vec(),
    );

    let wb = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new())
        .unwrap();
    let g = wb.graph();

    // 009.a: vararg call fails closed as DynamicCallee
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "src/main/kotlin/Vararg.kt"
            && u.raw_target.contains("takeVar")
            && u.reason == UnresolvedRefReason::DynamicCallee
    }));
    // 009.c: colliding dup symbols become SnapshotOrdinalOnly and Extracted call is withheld
    let dup_nodes: Vec<_> = g
        .nodes
        .values()
        .filter(|n| n.file_path == "src/main/kotlin/Collision.kt" && n.name == "dup")
        .collect();
    assert_eq!(dup_nodes.len(), 2);
    assert!(dup_nodes.iter().all(|n| n.identity_stability == IrIdentityStability::SnapshotOrdinalOnly));
    assert!(!g.edges.iter().any(|e| {
        e.provenance.site_file == "src/main/kotlin/Collision.kt"
            && e.confidence == Confidence::Extracted
            && e.dst.contains("dup")
    }));
    // 009.d1: super.m() outside class emits unresolved
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "src/main/kotlin/TopSuper.kt" && u.raw_target.contains("super")
    }));
    // 011.d: Swift inner nested func shadows outerTarget() and withholds outer fallback
    assert!(!g.edges.iter().any(|e| {
        e.provenance.site_file == "sw/Shadow.swift"
            && e.src.contains("wrap")
            && e.dst.contains("outerTarget")
    }));
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "sw/Shadow.swift"
            && u.raw_target == "outerTarget"
            && u.reason == UnresolvedRefReason::UnboundName
    }));
}

#[test]
fn d2_sem_bash_and_workspace_delta_controls() {
    // P2D-DEF-015.a/b Bash P1-IR-01 non-vacuous postcondition & transitive rdeps + self-source
    let mut b_srcs = BTreeMap::new();
    b_srcs.insert(
        "a.sh".to_string(),
        b"#!/usr/bin/env bash\nsource \"$(dirname \"${BASH_SOURCE[0]}\")/a.sh\"\nfa() { echo a; }\n".to_vec(),
    );
    b_srcs.insert(
        "b.sh".to_string(),
        b"#!/usr/bin/env bash\nsource \"$(dirname \"${BASH_SOURCE[0]}\")/a.sh\"\nfb() { fa; }\n".to_vec(),
    );
    b_srcs.insert(
        "c.sh".to_string(),
        b"#!/usr/bin/env bash\nsource \"$(dirname \"${BASH_SOURCE[0]}\")/b.sh\"\nfc() { fb; }\n".to_vec(),
    );
    let mut bb = BashGraphBuilder::build_from_sources(&b_srcs);
    assert!(bb
        .graph()
        .dependencies
        .forward_deps
        .get("a.sh")
        .is_none_or(|d| !d.contains("a.sh")));

    let mut b_upd = BTreeMap::new();
    b_upd.insert(
        "a.sh".to_string(),
        b"#!/usr/bin/env bash\nsource \"$DYN\"\nfa() { echo a2; }\n".to_vec(),
    );
    let brep = bb.apply_changes(&b_upd, &BTreeSet::new()).unwrap();
    assert!(brep.conservative_fallback_triggered);
    assert!(brep.reresolved_files.contains("b.sh"));
    assert!(brep.reresolved_files.contains("c.sh"));

    // P2D-DEF-013.a WorkspaceIR delta validator parity: recursive Calls remain legal in delta
    let mut ws_srcs = BTreeMap::new();
    ws_srcs.insert(
        "src/a.rs".to_string(),
        b"pub fn rec(n: u32) -> u32 { if n == 0 { 0 } else { rec(n - 1) } }\npub fn exported() -> u32 { 1 }\n".to_vec(),
    );
    ws_srcs.insert(
        "src/b.rs".to_string(),
        b"use crate::a::exported;\npub fn caller() -> u32 { exported() }\n".to_vec(),
    );
    let mut wb = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&ws_srcs, &BTreeMap::new())
        .unwrap();
    let mut upd_rec = BTreeMap::new();
    upd_rec.insert(
        "src/a.rs".to_string(),
        b"pub fn rec(n: u32) -> u32 { if n == 0 { 1 } else { rec(n - 1) } }\npub fn exported() -> u32 { 2 }\n".to_vec(),
    );
    wb.apply_changes(&upd_rec, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(wb.graph().edges.iter().any(|e| e.src == e.dst && e.relation == RelationKind::Calls));
}

#[test]
fn d2_r01_cross_file_rust_trait_impl_public_hydration_and_parity() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws_r01");
    let graphs = tmp.path().join("gr_r01");
    write_ws_file(
        &ws,
        "rs/Cargo.toml",
        "[package]\nname = \"r01_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_ws_file(
        &ws,
        "rs/src/lib.rs",
        "pub mod a;\npub mod b;\npub mod c;\npub fn helper() -> i32 { 1 }\n",
    );
    write_ws_file(&ws, "rs/src/a.rs", "pub struct Foo;\n");
    write_ws_file(
        &ws,
        "rs/src/b.rs",
        "use crate::a::Foo;\npub trait LocalTrait {}\nimpl LocalTrait for Foo {}\n",
    );
    write_ws_file(
        &ws,
        "rs/src/c.rs",
        "use crate::helper;\npub fn run() -> i32 { helper() }\n",
    );

    let cold = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    assert!(cold.graph().edges.iter().any(|e| {
        e.src == "rs/src/a.rs::Foo#struct"
            && e.dst == "rs/src/b.rs::LocalTrait#trait"
            && e.relation == RelationKind::Inherits
            && e.provenance.kind == EdgeProvenanceKind::RustTraitImpl
            && e.provenance.site_file == "rs/src/b.rs"
    }));

    let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(r1.outcome, PublishOutcome::Published { generation_id: 1, .. }));

    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let compat = IrCacheCompatKey::current_default_for_layout(&layout);
    let (hopt, out, reset_cnt) =
        IrCache::load_and_hydrate_workspace_for_test(&layout, &compat, IrCacheLimits::default())
            .unwrap();
    assert_eq!(out, CacheLoadOutcome::Hit);
    assert_eq!(reset_cnt, 0);
    assert_eq!(hopt.unwrap().graph(), cold.graph());

    // Subsequent edit on rs/src/c.rs preserves Hit (no CorruptReset) and cold/live/hydrated parity.
    write_ws_file(
        &ws,
        "rs/src/c.rs",
        "use crate::helper;\npub fn run() -> i32 { helper() + 1 }\n",
    );
    let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(r2.outcome, PublishOutcome::Published { generation_id: 2, .. }));
    assert_eq!(r2.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(r2.cache_stats.reset_count, 0);
    assert_eq!(r2.cache_stats.files_reparsed, 1);

    let cold_after = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    let (hopt2, out2, _) =
        IrCache::load_and_hydrate_workspace_for_test(&layout, &compat, IrCacheLimits::default())
            .unwrap();
    assert_eq!(out2, CacheLoadOutcome::Hit);
    assert_eq!(hopt2.unwrap().graph(), cold_after.graph());
}

#[test]
fn d2_r02_paths_rs_dependency_proof_and_inline_vs_file_super() {
    // Part 1: Proof clauses A-E on exact crates/priornoesis-core/src files.
    let jev_core_dir = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("priornoesis-core");
    let mut srcs = BTreeMap::new();
    for fname in ["git.rs", "lib.rs", "paths.rs", "policy.rs", "secrets.rs", "session.rs"] {
        srcs.insert(
            format!("rs/src/{fname}"),
            fs::read(jev_core_dir.join("src").join(fname)).unwrap(),
        );
    }
    let mut manifests = BTreeMap::new();
    manifests.insert(
        "rs/Cargo.toml".to_string(),
        fs::read(jev_core_dir.join("Cargo.toml")).unwrap(),
    );

    let mut live = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();
    let g0 = live.graph();

    // A/B/C: current paths.rs legitimately depends on rs/src/lib.rs through crate::envcompat,
    // whose inline module is defined in lib.rs. That dependency must be present without
    // self-dependency or spurious glob-import attribution.
    let paths_forward = g0
        .dependencies
        .forward_deps
        .get("rs/src/paths.rs")
        .expect("paths.rs must have a forward dependency on lib.rs through crate::envcompat");
    assert!(paths_forward.contains("rs/src/lib.rs"));
    assert!(!paths_forward.contains("rs/src/paths.rs"));
    assert!(g0
        .dependencies
        .reverse_deps
        .get("rs/src/lib.rs")
        .is_some_and(|r| r.contains("rs/src/paths.rs")));
    assert!(!g0.edges.iter().any(|e| {
        e.provenance.site_file == "rs/src/paths.rs"
            && e.provenance.kind == EdgeProvenanceKind::RustGlobUseImport
    }));
    assert!(g0.edges.iter().any(|e| {
        e.src == "rs/src/paths.rs::env_path#function"
            && e.dst == "rs/src/lib.rs::envcompat.var#function"
            && e.relation == RelationKind::Calls
            && e.provenance.kind == EdgeProvenanceKind::RustPathCall
    }));
    assert!(g0.edges.iter().any(|e| {
        e.src == "rs/src/paths.rs::tests.home_as_workspace_routes_cache_outside_home#function"
            && e.dst == "rs/src/lib.rs::envcompat.var_os#function"
            && e.relation == RelationKind::Calls
            && e.provenance.kind == EdgeProvenanceKind::RustPathCall
    }));

    // Persist and hydrate before body-only session.rs edit
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws_r02_core");
    let graphs = tmp.path().join("gr_r02_core");
    fs::create_dir_all(&ws).unwrap();
    let lay = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let compat = IrCacheCompatKey::current_default_for_layout(&lay);
    IrCache::persist_workspace_snapshot_for_test(
        &lay,
        &compat,
        &live,
        1,
        "66666666666666666666666666666666",
        IrCacheLimits::default(),
    )
    .unwrap();
    let (hopt, hout, _) =
        IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default())
            .unwrap();
    assert_eq!(hout, CacheLoadOutcome::Hit);
    let mut hydrated = hopt.unwrap();

    let sess_str = String::from_utf8(srcs["rs/src/session.rs"].clone()).unwrap();
    let sess_edited = format!(
        "{sess_str}\n#[allow(dead_code)]\nfn d2_r02_body_only_probe() -> usize {{ 3 }}\n"
    );
    assert_ne!(sess_edited, sess_str);
    let mut upd = BTreeMap::new();
    upd.insert("rs/src/session.rs".to_string(), sess_edited.as_bytes().to_vec());
    srcs.insert("rs/src/session.rs".to_string(), sess_edited.into_bytes());

    let rep_live = live
        .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    let rep_hyd = hydrated
        .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    let cold_after =
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();

    // D: Exact required re-resolution closure. Because paths.rs legitimately depends on
    // lib.rs through crate::envcompat, and lib.rs depends on its module children, the
    // body-only session.rs edit invalidates all six current core fixture files.
    let expected_reresolved: BTreeSet<String> = [
        "rs/src/git.rs",
        "rs/src/lib.rs",
        "rs/src/paths.rs",
        "rs/src/policy.rs",
        "rs/src/secrets.rs",
        "rs/src/session.rs",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    assert_eq!(rep_live.reresolved_files, expected_reresolved);
    assert_eq!(rep_hyd.reresolved_files, expected_reresolved);

    // E: Cold == live == hydrated exact graph & dependency agreement (paths.rs is not a missed dependent)
    assert_eq!(live.graph(), cold_after.graph());
    assert_eq!(hydrated.graph(), cold_after.graph());
    assert_eq!(live.graph().dependencies, cold_after.graph().dependencies);
    assert_eq!(hydrated.graph().dependencies, cold_after.graph().dependencies);

    // Part 2: Independent minimal fixture distinguishing inline `mod` `super::*` vs file-backed child `mod` `super::*`
    let mut min_srcs = BTreeMap::new();
    min_srcs.insert(
        "Cargo.toml".to_string(),
        b"[package]\nname = \"super_distinction\"\nversion = \"0.1.0\"\nedition = \"2021\"\n".to_vec(),
    );
    let mut code = BTreeMap::new();
    code.insert(
        "src/lib.rs".to_string(),
        b"pub mod inline_host;\npub mod child_mod;\npub fn lib_fn() -> i32 { 1 }\n".to_vec(),
    );
    code.insert(
        "src/inline_host.rs".to_string(),
        b"pub fn host_fn() -> i32 { 2 }\n#[cfg(test)]\nmod inner {\n    use super::*;\n    pub fn f() -> i32 { host_fn() }\n}\n".to_vec(),
    );
    code.insert(
        "src/child_mod.rs".to_string(),
        b"use super::*;\npub fn c() -> i32 { lib_fn() }\n".to_vec(),
    );

    let mut min_live =
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&code, &min_srcs).unwrap();
    let mg = min_live.graph();
    assert!(mg
        .dependencies
        .forward_deps
        .get("src/inline_host.rs")
        .is_none_or(|d| !d.contains("src/lib.rs") && !d.contains("src/inline_host.rs")));
    assert!(mg.dependencies.forward_deps["src/child_mod.rs"].contains("src/lib.rs"));

    let ws_min = tmp.path().join("ws_min");
    let gr_min = tmp.path().join("gr_min");
    fs::create_dir_all(&ws_min).unwrap();
    let lay_min = GraphPublisher::layout_for_worktree(&ws_min, &gr_min).unwrap();
    let compat_min = IrCacheCompatKey::current_default_for_layout(&lay_min);
    IrCache::persist_workspace_snapshot_for_test(
        &lay_min,
        &compat_min,
        &min_live,
        1,
        "77777777777777777777777777777777",
        IrCacheLimits::default(),
    )
    .unwrap();
    let (mh, mo, _) = IrCache::load_and_hydrate_workspace_for_test(
        &lay_min,
        &compat_min,
        IrCacheLimits::default(),
    )
    .unwrap();
    assert_eq!(mo, CacheLoadOutcome::Hit);
    let mut min_hyd = mh.unwrap();

    // Subsequent edit on src/lib.rs that genuinely invalidates dependent file-backed child_mod.rs, NOT inline_host.rs.
    let lib_v2 = b"pub mod inline_host;\npub mod child_mod;\npub fn lib_fn(x: i32) -> i32 { x + 1 }\npub fn extra() -> i32 { 3 }\n".to_vec();
    let mut lib_upd = BTreeMap::new();
    lib_upd.insert("src/lib.rs".to_string(), lib_v2.clone());
    code.insert("src/lib.rs".to_string(), lib_v2);

    let mrep_live = min_live
        .apply_changes(&lib_upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    let mrep_hyd = min_hyd
        .apply_changes(&lib_upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    let mcold_after =
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&code, &min_srcs).unwrap();

    assert!(mrep_live.reresolved_files.contains("src/child_mod.rs"));
    assert!(!mrep_live.reresolved_files.contains("src/inline_host.rs"));
    assert_eq!(mrep_live.reresolved_files, mrep_hyd.reresolved_files);
    assert_eq!(min_live.graph(), mcold_after.graph());
    assert_eq!(min_hyd.graph(), mcold_after.graph());
    assert_eq!(min_live.graph().dependencies, mcold_after.graph().dependencies);
    assert_eq!(min_hyd.graph().dependencies, mcold_after.graph().dependencies);
}

#[test]
fn d2_gap_01_unresolved_dedup_and_ordinal_targets() {
    // P2D-DEF-004.a..f: Duplicate same-line unresolved calls across C#, Bash, C, C++, Kotlin, and Swift
    // must deduplicate so capability.unresolved_references equals actual GraphIr unresolved count (cold & hydrated).
    let mut srcs = BTreeMap::new();
    srcs.insert(
        "cs/Dup.cs".to_string(),
        b"class DupCs { void f() { missingCs(); missingCs(); } }\n".to_vec(),
    );
    srcs.insert(
        "sh/dup.sh".to_string(),
        b"#!/usr/bin/env bash\nf() { missing_sh; missing_sh; }\n".to_vec(),
    );
    srcs.insert(
        "c/dup.c".to_string(),
        b"void f(void) { missing_c(); missing_c(); }\n".to_vec(),
    );
    srcs.insert(
        "cpp/dup.cpp".to_string(),
        b"void f() { missing_cpp(); missing_cpp(); }\n".to_vec(),
    );
    srcs.insert(
        "kt/Dup.kt".to_string(),
        b"package d\nfun f() { missingKt(); missingKt() }\n".to_vec(),
    );
    srcs.insert(
        "sw/Dup.swift".to_string(),
        b"func f() { missingSw(); missingSw() }\n".to_vec(),
    );

    let wb = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new())
        .unwrap();
    let g = wb.graph();

    for (path, expected_sym) in [
        ("cs/Dup.cs", "missingCs"),
        ("sh/dup.sh", "missing_sh"),
        ("c/dup.c", "missing_c"),
        ("cpp/dup.cpp", "missing_cpp"),
        ("kt/Dup.kt", "missingKt"),
        ("sw/Dup.swift", "missingSw"),
    ] {
        let actual_for_file: Vec<_> = g
            .unresolved_references
            .iter()
            .filter(|u| u.file == path)
            .collect();
        assert_eq!(
            g.files[path].capability.unresolved_references as usize,
            actual_for_file.len(),
            "unresolved count mismatch for {path}"
        );
        let target_hits = actual_for_file
            .iter()
            .filter(|u| u.raw_target.contains(expected_sym))
            .count();
        assert_eq!(
            target_hits, 1,
            "duplicate same-line unresolved target {expected_sym} must dedup to 1 in {path}"
        );
    }

    // Hydrated round-trip preserves exact deduplicated unresolved_references counts.
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws_dedup");
    let gr = tmp.path().join("gr_dedup");
    fs::create_dir_all(&ws).unwrap();
    let lay = GraphPublisher::layout_for_worktree(&ws, &gr).unwrap();
    let compat = IrCacheCompatKey::current_default_for_layout(&lay);
    IrCache::persist_workspace_snapshot_for_test(
        &lay,
        &compat,
        &wb,
        1,
        "88888888888888888888888888888888",
        IrCacheLimits::default(),
    )
    .unwrap();
    let (hopt, out, _) =
        IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default())
            .unwrap();
    assert_eq!(out, CacheLoadOutcome::Hit);
    assert_eq!(hopt.unwrap().graph(), g);

    // P2D-DEF-005.a: TS/JS withholds Confidence::Extracted edges to SnapshotOrdinalOnly targets.
    let mut ts_srcs = BTreeMap::new();
    ts_srcs.insert(
        "ts/ord.ts".to_string(),
        b"export class DupB {}\nexport class DupB {}\nexport class Sub extends DupB {}\nexport function dupFn() { return 1; }\nexport function dupFn() { return 2; }\n".to_vec(),
    );
    ts_srcs.insert(
        "ts/use_ord.ts".to_string(),
        b"import { dupFn } from './ord';\nexport const x = dupFn();\n".to_vec(),
    );
    let ts_wb = TsJsGraphBuilder::build_full_from_map(&ts_srcs).unwrap();
    let tg = ts_wb.graph();
    assert!(tg.nodes.values().any(|n| {
        n.file_path == "ts/ord.ts"
            && n.name == "dupFn"
            && n.identity_stability == IrIdentityStability::SnapshotOrdinalOnly
    }));
    assert!(!tg.edges.iter().any(|e| {
        e.confidence == Confidence::Extracted
            && tg
                .nodes
                .get(&e.dst)
                .is_some_and(|n| n.identity_stability == IrIdentityStability::SnapshotOrdinalOnly)
    }));
    assert!(tg.unresolved_references.iter().any(|u| {
        matches!(
            u.reason,
            UnresolvedRefReason::SnapshotOrdinalOnlyTarget { .. }
                | UnresolvedRefReason::AmbiguousTarget { .. }
        )
    }));

    // P2D-DEF-005.b: Rust withholds Confidence::Extracted edges to SnapshotOrdinalOnly targets.
    let mut rs_srcs = BTreeMap::new();
    rs_srcs.insert("src/lib.rs".to_string(), b"pub mod ord;\npub mod use_ord;\n".to_vec());
    rs_srcs.insert(
        "src/ord.rs".to_string(),
        b"pub fn dup() {}\npub fn dup() {}\n".to_vec(),
    );
    rs_srcs.insert(
        "src/use_ord.rs".to_string(),
        b"use crate::ord::dup;\npub fn g() { dup(); }\n".to_vec(),
    );
    let rs_wb = RustGraphBuilder::build_full_from_map(&rs_srcs).unwrap();
    let rg = rs_wb.graph();
    assert!(rg.nodes.values().any(|n| {
        n.file_path == "src/ord.rs"
            && n.name == "dup"
            && n.identity_stability == IrIdentityStability::SnapshotOrdinalOnly
    }));
    assert!(!rg.edges.iter().any(|e| {
        e.confidence == Confidence::Extracted
            && rg
                .nodes
                .get(&e.dst)
                .is_some_and(|n| n.identity_stability == IrIdentityStability::SnapshotOrdinalOnly)
    }));
    assert!(rg.unresolved_references.iter().any(|u| {
        u.file == "src/use_ord.rs"
            && matches!(
                u.reason,
                UnresolvedRefReason::AmbiguousTarget { .. }
                    | UnresolvedRefReason::SnapshotOrdinalOnlyTarget { .. }
            )
    }));
}

#[test]
fn d2_gap_02_codecs_hydration_metadata_and_cpp_hints() {
    // P2D-DEF-003.a (DynamicCallee codec fidelity + Java analysis_tier=2 preservation across hydration)
    {
        let mut j_srcs = BTreeMap::new();
        j_srcs.insert(
            "java/Dyn.java".to_string(),
            b"package d;\npublic class Dyn {\n  void take(int x) {}\n  void caller() { take(unknownVar); }\n}\n".to_vec(),
        );
        let wb = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&j_srcs, &BTreeMap::new())
            .unwrap();
        let g = wb.graph();
        assert!(g.unresolved_references.iter().any(|u| {
            u.file == "java/Dyn.java" && u.reason == UnresolvedRefReason::DynamicCallee
        }));
        assert_eq!(g.files["java/Dyn.java"].capability.analysis_tier, 2);

        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws_jdyn");
        let gr = tmp.path().join("gr_jdyn");
        fs::create_dir_all(&ws).unwrap();
        let lay = GraphPublisher::layout_for_worktree(&ws, &gr).unwrap();
        let compat = IrCacheCompatKey::current_default_for_layout(&lay);
        IrCache::persist_workspace_snapshot_for_test(
            &lay,
            &compat,
            &wb,
            1,
            "99999999999999999999999999999999",
            IrCacheLimits::default(),
        )
        .unwrap();
        let (hopt, out, _) =
            IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default())
                .unwrap();
        assert_eq!(out, CacheLoadOutcome::Hit);
        assert_eq!(hopt.unwrap().graph(), g);
    }

    // P2D-DEF-015.c: Bash hydration rejects body_fp mismatch and spurious file_deps with CorruptReset.
    {
        let mut b_srcs = BTreeMap::new();
        b_srcs.insert(
            "bin/a.sh".to_string(),
            b"#!/usr/bin/env bash\nfa() { echo a; }\n".to_vec(),
        );
        b_srcs.insert(
            "bin/b.sh".to_string(),
            b"#!/usr/bin/env bash\nsource ./a.sh\nfa\n".to_vec(),
        );
        let wb = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&b_srcs, &BTreeMap::new())
            .unwrap();

        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws_bash_tamper");
        let gr = tmp.path().join("gr_bash_tamper");
        fs::create_dir_all(&ws).unwrap();
        let lay = GraphPublisher::layout_for_worktree(&ws, &gr).unwrap();
        let compat = IrCacheCompatKey::current_default_for_layout(&lay);

        IrCache::persist_workspace_snapshot_for_test(
            &lay,
            &compat,
            &wb,
            1,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            IrCacheLimits::default(),
        )
        .unwrap();
        let row = load_single_cached_row(&lay, "bin/b.sh");
        let tampered_bfp = "deadbeef_tampered_bfp";
        let p_b3 = framed_blob_b3(
            b"PARSED",
            &row.rel_path,
            &row.partition,
            &row.content_blake3,
            tampered_bfp,
            &row.file_resolution_fp,
            &row.resolution_fp,
            &row.parse_status,
            &row.resolution_completeness,
            &row.parsed_payload,
        );
        let r_b3 = framed_blob_b3(
            b"RESOLVED",
            &row.rel_path,
            &row.partition,
            &row.content_blake3,
            tampered_bfp,
            &row.file_resolution_fp,
            &row.resolution_fp,
            &row.parse_status,
            &row.resolution_completeness,
            &row.resolved_payload,
        );
        run_sqlite(
            &lay.ir_cache_file,
            "UPDATE cached_files SET body_fp = ?, parsed_payload_blake3 = ?, resolved_payload_blake3 = ? WHERE rel_path = ?",
            &[
                tampered_bfp.to_string(),
                p_b3,
                r_b3,
                "bin/b.sh".to_string(),
            ],
        );
        let (h, out, rc) =
            IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default())
                .unwrap();
        assert!(h.is_none());
        assert_eq!(out, CacheLoadOutcome::CorruptReset);
        assert!(rc >= 1);

        // Spurious file_deps row must fail hydration with CorruptReset.
        IrCache::persist_workspace_snapshot_for_test(
            &lay,
            &compat,
            &wb,
            2,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            IrCacheLimits::default(),
        )
        .unwrap();
        run_sqlite(
            &lay.ir_cache_file,
            "INSERT OR IGNORE INTO file_deps(src_file, dst_file) VALUES (?, ?)",
            &["bin/a.sh".to_string(), "bin/b.sh".to_string()],
        );
        let (h2, out2, rc2) =
            IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default())
                .unwrap();
        assert!(h2.is_none());
        assert_eq!(out2, CacheLoadOutcome::CorruptReset);
        assert!(rc2 >= 1);
    }

    // P2D-DEF-017.b: TS/JS hydration rejects inconsistent has_wildcard_import metadata.
    {
        let mut ts_srcs = BTreeMap::new();
        ts_srcs.insert(
            "ts/a.ts".to_string(),
            b"export function ping(): number { return 1; }\n".to_vec(),
        );
        let wb = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&ts_srcs, &BTreeMap::new())
            .unwrap();
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws_ts_tamper");
        let gr = tmp.path().join("gr_ts_tamper");
        fs::create_dir_all(&ws).unwrap();
        let lay = GraphPublisher::layout_for_worktree(&ws, &gr).unwrap();
        let compat = IrCacheCompatKey::current_default_for_layout(&lay);
        IrCache::persist_workspace_snapshot_for_test(
            &lay,
            &compat,
            &wb,
            1,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            IrCacheLimits::default(),
        )
        .unwrap();
        run_sqlite(
            &lay.ir_cache_file,
            "UPDATE cached_files SET has_wildcard_import = 1 WHERE rel_path = ?",
            &["ts/a.ts".to_string()],
        );
        let (h, out, rc) =
            IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default())
                .unwrap();
        assert!(h.is_none());
        assert_eq!(out, CacheLoadOutcome::CorruptReset);
        assert!(rc >= 1);
    }

    // P2D-DEF-018.kt_parse_status: Kotlin PartialError parse_status preserved on Hit and cross-checked on tamper.
    {
        let mut kt_srcs = BTreeMap::new();
        kt_srcs.insert(
            "src/Bad.kt".to_string(),
            b"fun broken( { }\nfun ok() {}\n".to_vec(),
        );
        let wb = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&kt_srcs, &BTreeMap::new())
            .unwrap();
        assert_eq!(wb.graph().files["src/Bad.kt"].capability.parse_status, "partial_error");

        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws_kt_status");
        let gr = tmp.path().join("gr_kt_status");
        fs::create_dir_all(&ws).unwrap();
        let lay = GraphPublisher::layout_for_worktree(&ws, &gr).unwrap();
        let compat = IrCacheCompatKey::current_default_for_layout(&lay);
        IrCache::persist_workspace_snapshot_for_test(
            &lay,
            &compat,
            &wb,
            1,
            "cccccccccccccccccccccccccccccccc",
            IrCacheLimits::default(),
        )
        .unwrap();
        let (hopt, out, _) =
            IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default())
                .unwrap();
        assert_eq!(out, CacheLoadOutcome::Hit);
        assert_eq!(
            hopt.unwrap().graph().files["src/Bad.kt"].capability.parse_status,
            "partial_error"
        );

        let row = load_single_cached_row(&lay, "src/Bad.kt");
        let p_b3 = framed_blob_b3(
            b"PARSED",
            &row.rel_path,
            &row.partition,
            &row.content_blake3,
            &row.body_fp,
            &row.file_resolution_fp,
            &row.resolution_fp,
            "ok",
            &row.resolution_completeness,
            &row.parsed_payload,
        );
        let r_b3 = framed_blob_b3(
            b"RESOLVED",
            &row.rel_path,
            &row.partition,
            &row.content_blake3,
            &row.body_fp,
            &row.file_resolution_fp,
            &row.resolution_fp,
            "ok",
            &row.resolution_completeness,
            &row.resolved_payload,
        );
        run_sqlite(
            &lay.ir_cache_file,
            "UPDATE cached_files SET parse_status = 'ok', parsed_payload_blake3 = ?, resolved_payload_blake3 = ? WHERE rel_path = ?",
            &[p_b3, r_b3, "src/Bad.kt".to_string()],
        );
        let (h_bad, out_bad, rc_bad) =
            IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default())
                .unwrap();
        assert!(h_bad.is_none());
        assert_eq!(out_bad, CacheLoadOutcome::CorruptReset);
        assert!(rc_bad >= 1);
    }

    // P2D-DEF-013.d: C++ qualified hints (`ns::Svc::run` & leading `::ns::Svc::run`) build & verify anchors.
    {
        let resolver = UnifiedSymbolResolver::new();
        let cpp_v1 = b"namespace ns {\nclass Svc {\npublic:\n  int run() { return 1; }\n};\n}\n";
        let cpp_v2 = b"namespace ns {\nclass Svc {\npublic:\n  int run() { return 2; }\n};\n}\n";
        let spec1 = resolver
            .build_anchor_from_bytes("src/svc.cpp", cpp_v1, Some("ns::Svc::run"))
            .unwrap();
        let spec2 = resolver
            .build_anchor_from_bytes("src/svc.cpp", cpp_v1, Some("::ns::Svc::run"))
            .unwrap();
        assert_eq!(spec1.canonical_key, spec2.canonical_key);
        assert_eq!(spec1.fp_v2_ast, spec2.fp_v2_ast);
        assert!(
            spec1
                .fp_v2_ast
                .as_deref()
                .is_some_and(|fp| fp.starts_with("ast-v2:cpp:1:1:"))
        );

        let verify_unchanged = resolver.verify_anchor_bytes(
            &AnchorVerifyInput {
                rel_path: "src/svc.cpp",
                symbol_name: Some("run"),
                canonical_key: spec1.canonical_key.as_deref(),
                signature_hash: spec1.signature_hash.as_deref(),
                fp_v1_legacy: spec1.fp_v1_legacy.as_deref(),
                fp_v2_ast: spec1.fp_v2_ast.as_deref(),
            },
            cpp_v1,
        );
        assert_eq!(verify_unchanged.state, AnchorState::AnchorUnchanged);

        let verify_modified = resolver.verify_anchor_bytes(
            &AnchorVerifyInput {
                rel_path: "src/svc.cpp",
                symbol_name: Some("run"),
                canonical_key: spec1.canonical_key.as_deref(),
                signature_hash: spec1.signature_hash.as_deref(),
                fp_v1_legacy: spec1.fp_v1_legacy.as_deref(),
                fp_v2_ast: spec1.fp_v2_ast.as_deref(),
            },
            cpp_v2,
        );
        assert_eq!(verify_modified.state, AnchorState::CodeModifiedSinceSaved);
    }
}

#[test]
fn d2_gap_03_competing_candidates_scope_and_binding_identity() {
    // TS/JS 007.d1 (unknown wildcard competitor), 020.c (export * as ns), 020.e (aliased factory):
    {
        let mut ts_srcs = BTreeMap::new();
        ts_srcs.insert(
            "ts/known.ts".to_string(),
            b"export function kfn() { return 1; }\nexport class Box { ping() {} }\nexport const makeBox = () => new Box();\n".to_vec(),
        );
        ts_srcs.insert(
            "ts/barrel.ts".to_string(),
            b"export * from './known';\nexport * from './missing_ext';\n".to_vec(),
        );
        ts_srcs.insert(
            "ts/use_barrel.ts".to_string(),
            b"import { kfn } from './barrel';\nexport const z = kfn();\n".to_vec(),
        );
        ts_srcs.insert(
            "ts/ns_re.ts".to_string(),
            b"export * as ns from './known';\n".to_vec(),
        );
        ts_srcs.insert(
            "ts/use_fac.ts".to_string(),
            b"import { makeBox as mb } from './known';\nexport function g() { const b = mb(); b.ping(); }\n".to_vec(),
        );
        let ts_wb = TsJsGraphBuilder::build_full_from_map(&ts_srcs).unwrap();
        let tg = ts_wb.graph();
        // 007.d1: unresolved external wildcard blocks unambiguous resolution
        assert!(!tg.edges.iter().any(|e| {
            e.provenance.site_file == "ts/use_barrel.ts" && e.dst.contains("kfn")
        }));
        assert!(tg.unresolved_references.iter().any(|u| {
            u.file == "ts/use_barrel.ts" && u.reason == UnresolvedRefReason::WildcardSourceUnavailable
        }));
        // 020.c: `export * as ns` does not set `has_wildcard_import`
        assert!(!tg.files["ts/ns_re.ts"].has_wildcard_import);
        // 020.e: aliased factory `mb()` resolves `b.ping()` to `Box.ping`
        assert!(tg.edges.iter().any(|e| {
            e.provenance.site_file == "ts/use_fac.ts"
                && e.src.contains("::g#")
                && e.dst.contains("Box.ping")
        }));
    }

    // Java 014.b: instance method shadowed by User<T>; static Inner.stat(T) resolves to class T.
    {
        let mut j_srcs = BTreeMap::new();
        j_srcs.insert("java/T.java".to_string(), b"package j;\npublic class T {}\n".to_vec());
        j_srcs.insert(
            "java/User.java".to_string(),
            b"package j;\npublic class User<T> {\n  void inst(T p) { T loc = null; }\n  static class Inner { void stat(T p) { T loc2 = null; } }\n}\n".to_vec(),
        );
        let j_wb = JavaGraphBuilder::build_full_from_map(&j_srcs).unwrap();
        let jg = j_wb.graph();
        assert!(!jg.edges.iter().any(|e| {
            e.provenance.site_file == "java/User.java"
                && e.src.contains("inst")
                && e.dst == "java/T.java::T#class"
        }));
        assert!(jg.edges.iter().any(|e| {
            e.provenance.site_file == "java/User.java"
                && e.src.contains("stat")
                && e.dst == "java/T.java::T#class"
        }));
        assert_eq!(jg.files["java/User.java"].capability.analysis_tier, 2);
    }

    // Rust 017.r1 (inner #![cfg] applies to scope_cfg) & 006.a negative (impl &'a Foo does NOT bind self to Foo).
    {
        let mut rs_srcs = BTreeMap::new();
        rs_srcs.insert(
            "src/lib.rs".to_string(),
            b"pub mod outer;\npub struct Foo;\npub trait Tr { fn m(&self); }\nimpl Foo { pub fn ping(&self) {} }\nimpl<'a> Tr for &'a Foo { fn m(&self) { self.ping(); } }\nuse crate::outer::gated::gated_fn;\npub fn call_gated() { gated_fn(); }\n".to_vec(),
        );
        rs_srcs.insert("src/outer/mod.rs".to_string(), b"pub mod gated;\n".to_vec());
        rs_srcs.insert(
            "src/outer/gated.rs".to_string(),
            b"#![cfg(feature = \"enabled\")]\npub fn gated_fn() {}\n".to_vec(),
        );
        let rs_wb = RustGraphBuilder::build_full_from_map(&rs_srcs).unwrap();
        let rg = rs_wb.graph();
        assert!(!rg.edges.iter().any(|e| e.dst.contains("gated_fn")));
        assert!(rg.unresolved_references.iter().any(|u| {
            u.file == "src/lib.rs"
                && u.raw_target == "gated_fn"
                && u.reason == UnresolvedRefReason::MacroOrCfgUnsupported
        }));
        assert!(!rg.edges.iter().any(|e| {
            e.src.contains("::Tr.m#") && e.dst.contains("Foo.ping")
        }));
    }

    // Kotlin 009.b: unambiguous type lookup & WildcardSourceUnavailable propagation.
    {
        let mut kt_srcs = BTreeMap::new();
        kt_srcs.insert("src/main/kotlin/p1/Shared.kt".to_string(), b"package p1\ninterface Shared\n".to_vec());
        kt_srcs.insert("src/main/kotlin/p2/Shared.kt".to_string(), b"package p2\ninterface Shared\n".to_vec());
        kt_srcs.insert(
            "src/main/kotlin/use/UseAmb.kt".to_string(),
            b"package u\nimport p1.*\nimport p2.*\ninterface Sub : Shared\n".to_vec(),
        );
        kt_srcs.insert(
            "src/main/kotlin/use/UseWild.kt".to_string(),
            b"package u2\nimport ext_missing.*\nfun useWild() { mystery() }\n".to_vec(),
        );
        let kt_wb = KotlinGraphBuilder::build_from_sources(&kt_srcs);
        let kg = kt_wb.graph();
        assert!(!kg.edges.iter().any(|e| {
            e.provenance.site_file == "src/main/kotlin/use/UseAmb.kt" && e.dst.contains("Shared#")
        }));
        assert!(kg.unresolved_references.iter().any(|u| {
            u.file == "src/main/kotlin/use/UseAmb.kt"
                && u.raw_target == "Shared"
                && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
        }));
        assert!(kg.unresolved_references.iter().any(|u| {
            u.file == "src/main/kotlin/use/UseWild.kt"
                && u.raw_target == "mystery"
                && u.reason == UnresolvedRefReason::WildcardSourceUnavailable
        }));
    }

    // C++ 018.cpp_odr (SymbolNotFoundInModule vs AmbiguousTarget) & 002.b (Error/Unavailable caps).
    {
        let mut cpp_srcs = BTreeMap::new();
        cpp_srcs.insert(
            "s.hpp".to_string(),
            b"struct S { static void missing_def(); static void dup_def(); };\n".to_vec(),
        );
        cpp_srcs.insert(
            "tu1.cpp".to_string(),
            b"#include \"s.hpp\"\nvoid S::dup_def() {}\nvoid run() { S::missing_def(); S::dup_def(); }\n".to_vec(),
        );
        cpp_srcs.insert(
            "tu2.cpp".to_string(),
            b"#include \"s.hpp\"\nvoid S::dup_def() {}\n".to_vec(),
        );
        let cb = CppGraphBuilder::build_from_sources(&cpp_srcs);
        let cg = cb.graph();
        assert!(cg.unresolved_references.iter().any(|u| {
            u.file == "tu1.cpp"
                && u.raw_target.contains("missing_def")
                && u.reason == UnresolvedRefReason::SymbolNotFoundInModule
        }));
        assert!(cg.unresolved_references.iter().any(|u| {
            u.file == "tu1.cpp"
                && u.raw_target.contains("dup_def")
                && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
        }));
    }

    // Python 008.b (__init__.py precedence), 008.c (SelfAttrBinding scoping), 008.e (same-line aliases),
    // 019.a (declaration-order rebinding), 019.c (same-line multi-function byte spans):
    {
        let mut py_srcs = BTreeMap::new();
        py_srcs.insert(
            "pkg2/__init__.py".to_string(),
            b"def winner():\n    return 1\n".to_vec(),
        );
        py_srcs.insert(
            "pkg2.py".to_string(),
            b"def loser():\n    return 2\n".to_vec(),
        );
        py_srcs.insert(
            "use_py.py".to_string(),
            b"from pkg2 import winner\n\ndef target_a():\n    return 1\n\ndef target_b():\n    return 2\n\nclass A:\n    def m(self):\n        return 10\n\nclass B:\n    def m(self):\n        return 20\n\nclass Host1:\n    def __init__(self):\n        self.item = A()\n    def go1(self):\n        return self.item.m()\n\nclass Host2:\n    def __init__(self):\n        self.item = B()\n    def go2(self):\n        return self.item.m()\n\ndef rebind_test():\n    return 0\nrebind_test = target_b\n\ndef f_line(): return target_a()\ndef g_line(): return target_b()\n\ndef driver():\n    a = target_a; b = target_b\n    return winner() + a() + b() + rebind_test() + f_line() + g_line()\n".to_vec(),
        );
        let py_wb = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&py_srcs, &BTreeMap::new())
            .unwrap();
        let pg = py_wb.graph();

        // 008.b: pkg2/__init__.py wins over pkg2.py
        assert!(pg.edges.iter().any(|e| {
            e.provenance.site_file == "use_py.py"
                && e.dst == "pkg2/__init__.py::winner#function"
        }));
        // 008.c: Host1.go1 -> A.m (NOT B.m) and Host2.go2 -> B.m (NOT A.m)
        assert!(pg.edges.iter().any(|e| {
            e.src.contains("Host1.go1") && e.dst.contains("A.m")
        }));
        assert!(!pg.edges.iter().any(|e| {
            e.src.contains("Host1.go1") && e.dst.contains("B.m")
        }));
        assert!(pg.edges.iter().any(|e| {
            e.src.contains("Host2.go2") && e.dst.contains("B.m")
        }));
        // 008.e + 019.a + 019.c: aliases, declaration-order rebind, and same-line multi-function scopes
        assert!(pg.edges.iter().any(|e| e.src.contains("driver") && e.dst.contains("target_a")));
        assert!(pg.edges.iter().any(|e| e.src.contains("driver") && e.dst.contains("target_b")));
        assert!(pg.edges.iter().any(|e| e.src.contains("f_line") && e.dst.contains("target_a")));
        assert!(pg.edges.iter().any(|e| e.src.contains("g_line") && e.dst.contains("target_b")));

        // SQLite hydration preserves SelfAttrBinding scope_id/byte_offset parity.
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws_py_gaps");
        let gr = tmp.path().join("gr_py_gaps");
        fs::create_dir_all(&ws).unwrap();
        let lay = GraphPublisher::layout_for_worktree(&ws, &gr).unwrap();
        let compat = IrCacheCompatKey::current_default_for_layout(&lay);
        IrCache::persist_workspace_snapshot_for_test(
            &lay,
            &compat,
            &py_wb,
            1,
            "dddddddddddddddddddddddddddddddd",
            IrCacheLimits::default(),
        )
        .unwrap();
        let (hopt, out, _) =
            IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default())
                .unwrap();
        assert_eq!(out, CacheLoadOutcome::Hit);
        assert_eq!(hopt.unwrap().graph(), pg);
    }

    // P2D-DEF-013.a: Public incremental apply_changes across delete + stability downgrade preserves
    // GraphIr invariants and exact cold/live parity.
    {
        let mut ws_srcs = BTreeMap::new();
        ws_srcs.insert(
            "ts/prov.ts".to_string(),
            b"export function expFn() { return 1; }\n".to_vec(),
        );
        ws_srcs.insert(
            "ts/cons.ts".to_string(),
            b"import { expFn } from './prov';\nexport function c() { return expFn(); }\n".to_vec(),
        );
        let mut live =
            WorkspaceGraphBuilder::build_full_from_map_with_manifests(&ws_srcs, &BTreeMap::new())
                .unwrap();

        // 1) Downgrade expFn from DurableCanonical to SnapshotOrdinalOnly (duplicate decl) while cons.ts is untouched:
        let dup_prov = b"export function expFn() { return 1; }\nexport function expFn() { return 2; }\n".to_vec();
        let mut upd1 = BTreeMap::new();
        upd1.insert("ts/prov.ts".to_string(), dup_prov.clone());
        ws_srcs.insert("ts/prov.ts".to_string(), dup_prov);
        live.apply_changes(&upd1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let cold1 =
            WorkspaceGraphBuilder::build_full_from_map_with_manifests(&ws_srcs, &BTreeMap::new())
                .unwrap();
        assert_eq!(live.graph(), cold1.graph());
        assert!(live.graph().validate_invariants().is_ok());

        // 2) Delete expFn completely while cons.ts is untouched:
        let empty_prov = b"export const other = 1;\n".to_vec();
        let mut upd2 = BTreeMap::new();
        upd2.insert("ts/prov.ts".to_string(), empty_prov.clone());
        ws_srcs.insert("ts/prov.ts".to_string(), empty_prov);
        live.apply_changes(&upd2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let cold2 =
            WorkspaceGraphBuilder::build_full_from_map_with_manifests(&ws_srcs, &BTreeMap::new())
                .unwrap();
        assert_eq!(live.graph(), cold2.graph());
        assert!(live.graph().validate_invariants().is_ok());
    }
}
