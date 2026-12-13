#![cfg(feature = "lang-go")]
//! Phase 2D-D3 builder-semantics v7 community compatibility transition controls
//! (Owner decision OD-D3-COMPAT-A: CURRENT_BUILDER_SEMANTICS_VER 6 -> 7).

#[path = "common/d3_go_fixture.rs"]
mod d3_go_fixture;

use d3_go_fixture::{assert_csr_matches, fixture, stale_singleton_assignment, write_ws};
use priornoesis_graph::csr::{compile_graph_ir_to_csr_with_communities, serialize_framed_snapshot};
use priornoesis_graph::leiden::{decide_or_recompute_communities, detect_communities, CommunityAssignment, CommunityPolicy};
use priornoesis_graph::scanner::{scan_workspace_worktree_with_options, ScanHooks, ScanOptions};
use priornoesis_graph::{
    CacheLoadOutcome, CsrHeaderMetadata, GraphPublisher, LeidenConfig, PublishOptions, PublishOutcome,
    WorkspaceGraphBuilder, CURRENT_ABI_FLAGS, CURRENT_BUILDER_SEMANTICS_VER, IR_CODEC_VERSION,
    JEVIDX_FORMAT_VERSION,
};
use priornoesis_storage::{GraphManifest, GraphWorktreeLayout};
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

// ---------------------------------------------------------------------------------------
// Builder-semantics v7 compatibility transition (Owner decision OD-D3-COMPAT-A)
// ---------------------------------------------------------------------------------------

fn plant_csr(ws: &Path, layout: &GraphWorktreeLayout, ca: &CommunityAssignment, ver: u32) {
    layout.ensure_dirs().unwrap();
    let scan = scan_workspace_worktree_with_options(ws, &ScanHooks::default(), ScanOptions::default()).unwrap();
    let full = WorkspaceGraphBuilder::build_full_from_dir(ws).unwrap();
    let meta = CsrHeaderMetadata {
        generation_id: 1,
        git_oid_len: scan.digest.git_oid_len,
        git_head_oid: scan.digest.git_head_oid,
        dirty_sig: scan.digest.dirty_sig,
        built_at_unix: 1_764_096_000,
    };
    let snap = compile_graph_ir_to_csr_with_communities(full.graph(), meta, Some(ca)).unwrap();
    let (bytes, hdr) = serialize_framed_snapshot(&snap).unwrap();
    let snap1 = layout.snapshot_path(1);
    fs::write(&snap1, &bytes).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&snap1, fs::Permissions::from_mode(0o400)).unwrap();
    let manifest = GraphManifest {
        schema_version: 1,
        generation_id: 1,
        snapshot_file: "snapshots/gen-000001.jev".to_string(),
        format_version: JEVIDX_FORMAT_VERSION,
        abi_flags: CURRENT_ABI_FLAGS,
        builder_semantics_ver: ver,
        payload_blake3: hex::encode(hdr.payload_blake3),
        git_oid_len: scan.digest.git_oid_len,
        git_head_oid_hex: hex::encode(&scan.digest.git_head_oid[..usize::from(scan.digest.git_oid_len)]),
        dirty_sig_hex: hex::encode(scan.digest.dirty_sig),
        built_at_unix: hdr.built_at_unix,
        file_count: full.graph().files.len() as u32,
        node_count: full.graph().nodes.len() as u32,
        edge_count: snap.out_edges.len() as u32,
        ast_coverage_bps: hdr.ast_coverage_bps,
    };
    fs::write(&layout.manifest_file, manifest.to_bounded_json_bytes().unwrap()).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&layout.manifest_file, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn d3_compat_01_v6_csr_fast_exit_rejected_v7_recomputed_and_reused() {
    assert_eq!(CURRENT_BUILDER_SEMANTICS_VER, 9);
    assert_eq!(IR_CODEC_VERSION, 3);
    let (s, m) = fixture();
    let cfg = LeidenConfig::default();
    let opts = PublishOptions::default();

    // Positive control: identical planted artifacts tagged with the CURRENT version ARE reused,
    // so the only reuse discriminator exercised below is builder_semantics_ver.
    {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        write_ws(&ws, &s, &m);
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        let cold = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        let stale = stale_singleton_assignment(cold.graph());
        plant_csr(&ws, &layout, &stale, CURRENT_BUILDER_SEMANTICS_VER);
        let r = GraphPublisher::publish_worktree(&ws, &graphs, &opts).unwrap();
        assert!(matches!(r.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }));
        assert_csr_matches(&layout, &stale);
    }

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    write_ws(&ws, &s, &m);
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let cold = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    let stale = stale_singleton_assignment(cold.graph());
    let v7 = detect_communities(cold.graph(), &cfg).unwrap();
    assert_ne!(stale.node_communities_vec, v7.node_communities_vec, "stale stand-in must differ");
    plant_csr(&ws, &layout, &stale, 6);

    let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &opts).unwrap();
    match &r1.outcome {
        PublishOutcome::Published { generation_id, manifest } => {
            assert_eq!(*generation_id, 2);
            assert_eq!(manifest.builder_semantics_ver, 9);
        }
        other => panic!("pre-D3 v6 CSR must not be reused: {other:?}"),
    }
    assert!(r1.cache_stats.community_recomputed);
    assert_csr_matches(&layout, &v7);

    let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &opts).unwrap();
    match &r2.outcome {
        PublishOutcome::ReusedExisting { generation_id, manifest } => {
            assert_eq!(*generation_id, 2);
            assert_eq!(manifest.builder_semantics_ver, 9);
        }
        other => panic!("unchanged-source v7 publication must be reused: {other:?}"),
    }
    assert_csr_matches(&layout, &v7);
}

fn frame_part(h: &mut blake3::Hasher, tag: &[u8], val: &[u8]) {
    h.update(&(tag.len() as u32).to_le_bytes());
    h.update(tag);
    h.update(&(val.len() as u64).to_le_bytes());
    h.update(val);
}

fn community_blob_and_b3(wt: &str, st: &priornoesis_graph::CommunityCacheState) -> (Vec<u8>, String) {
    let mut blob = b"JEVCMST\0".to_vec();
    blob.extend_from_slice(&2u32.to_le_bytes());
    blob.extend_from_slice(&rkyv::to_bytes::<rkyv::rancor::Error>(st).unwrap());
    let mut h = blake3::Hasher::new();
    frame_part(&mut h, b"KIND", b"COMM_STATE_V1");
    frame_part(&mut h, b"WT", wt.as_bytes());
    frame_part(&mut h, b"DATA", &blob);
    (blob, hex::encode(h.finalize().as_bytes()))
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
    assert!(out.status.success(), "sqlite failed: {}", String::from_utf8_lossy(&out.stderr));
}

fn query_i64(db_path: &Path, sql: &str) -> i64 {
    let out = Command::new("python3")
        .arg("-c")
        .arg("import sqlite3, sys; db=sqlite3.connect(sys.argv[1]); print(db.execute(sys.argv[2]).fetchone()[0])")
        .arg(db_path)
        .arg(sql)
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout).trim().parse().unwrap()
}

fn set_manifest_version(layout: &GraphWorktreeLayout, ver: u32) {
    let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&layout.manifest_file).unwrap()).unwrap();
    v["builder_semantics_ver"] = serde_json::json!(ver);
    #[cfg(unix)]
    fs::set_permissions(&layout.manifest_file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&layout.manifest_file, serde_json::to_vec(&v).unwrap()).unwrap();
}

/// Publishes v7, then plants a stale (singleton) community state into the genuine IR cache.
fn setup_stale_community_cache(ws: &Path, graphs: &Path, meta_ver: u32) -> (GraphWorktreeLayout, CommunityAssignment) {
    let (s, m) = fixture();
    write_ws(ws, &s, &m);
    let r1 = GraphPublisher::publish_worktree(ws, graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(r1.outcome, PublishOutcome::Published { generation_id: 1, .. }));
    let layout = GraphPublisher::layout_for_worktree(ws, graphs).unwrap();
    let cold = WorkspaceGraphBuilder::build_full_from_dir(ws).unwrap();
    let genuine = decide_or_recompute_communities(cold.graph(), None, CommunityPolicy::default(), &LeidenConfig::default()).unwrap();
    let mut stale = genuine.cache_state.clone();
    stale.baseline_node_communities = (0..stale.baseline_node_keys.len() as u32).collect();
    let (blob, b3) = community_blob_and_b3(&layout.worktree_id, &stale);
    run_sqlite(
        &layout.ir_cache_file,
        "UPDATE cache_meta SET community_state_blob = ?, community_state_blake3 = ?, builder_semantics_ver = ? WHERE id = 1",
        &[format!("HEX:{}", hex::encode(&blob)), b3, meta_ver.to_string()],
    );
    (layout, stale_singleton_assignment(cold.graph()))
}

#[test]
fn d3_compat_02_v6_ir_and_community_cache_cannot_survive() {
    let cfg = LeidenConfig::default();
    let opts = PublishOptions::default();
    let body_edit = "package shapes\n\nfunc helper() int { return 3 }\n";

    // Positive control: a stale community state carried under the CURRENT version is reused by
    // hysteresis after a body-only edit (shows the threat is real and version gating is required).
    {
        let tmp = TempDir::new().unwrap();
        let (ws, graphs) = (tmp.path().join("ws"), tmp.path().join("graphs"));
        let (layout, _) = setup_stale_community_cache(&ws, &graphs, CURRENT_BUILDER_SEMANTICS_VER);
        fs::write(ws.join("shapes/util.go"), body_edit).unwrap();
        let r = GraphPublisher::publish_worktree(&ws, &graphs, &opts).unwrap();
        assert_eq!(r.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert!(!r.cache_stats.community_recomputed);
        let cold = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_csr_matches(&layout, &stale_singleton_assignment(cold.graph()));
    }

    // Pre-D3 state: v6 manifest + v6 IR cache metadata + stale community blob, unchanged source.
    let tmp = TempDir::new().unwrap();
    let (ws, graphs) = (tmp.path().join("ws"), tmp.path().join("graphs"));
    let (layout, stale) = setup_stale_community_cache(&ws, &graphs, 6);
    set_manifest_version(&layout, 6);
    let r = GraphPublisher::publish_worktree(&ws, &graphs, &opts).unwrap();
    match &r.outcome {
        PublishOutcome::Published { generation_id, manifest } => {
            assert_eq!(*generation_id, 2);
            assert_eq!(manifest.builder_semantics_ver, 9);
        }
        other => panic!("v6 manifest must not fast-exit: {other:?}"),
    }
    assert_eq!(r.cache_stats.load_outcome, CacheLoadOutcome::IncompatibleReset);
    assert_eq!(r.cache_stats.reset_count, 1);
    assert!(r.cache_stats.community_recomputed);
    let cold = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    let v7 = detect_communities(cold.graph(), &cfg).unwrap();
    assert_ne!(v7.node_communities_vec, stale.node_communities_vec);
    assert_csr_matches(&layout, &v7);
    assert_eq!(query_i64(&layout.ir_cache_file, "SELECT builder_semantics_ver FROM cache_meta WHERE id = 1"), 9);
    assert!(!layout.snapshot_path(1).exists(), "prior generation pruned per R-3 default keep_recent=1");

    let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &opts).unwrap();
    assert!(matches!(r2.outcome, PublishOutcome::ReusedExisting { generation_id: 2, .. }));
    fs::write(ws.join("shapes/util.go"), body_edit).unwrap();
    let r3 = GraphPublisher::publish_worktree(&ws, &graphs, &opts).unwrap();
    assert!(matches!(r3.outcome, PublishOutcome::Published { generation_id: 3, .. }));
    assert_eq!(r3.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(r3.cache_stats.reset_count, 0);
    assert!(!r3.cache_stats.community_recomputed);
    assert_csr_matches(&layout, &v7);
    // Worktree sources are never mutated by the transition.
    let (s, _) = fixture();
    for (rel, bytes) in &s {
        if rel != "shapes/util.go" {
            assert_eq!(&fs::read(ws.join(rel)).unwrap(), bytes);
        }
    }
}
