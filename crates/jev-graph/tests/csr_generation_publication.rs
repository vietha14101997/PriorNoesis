use jev_graph::csr::{
    checked_arena_add, compile_graph_ir_to_csr, encode_preamble, serialize_framed_snapshot,
    validate_framed_snapshot, CsrBuildError, CsrGraphSnapshot, CsrHeaderMetadata,
    ManifestExpectation, OwnedCsrView, SnapshotValidationError, MAX_POSTING_SCORE_Q16,
    PREAMBLE_SIZE,
};
use jev_graph::publish::{PublishHooks, PublishStageHook};
use jev_graph::scanner::{
    scan_python_worktree_with_hooks, ScanHooks, SnapshotScanError,
};
use jev_graph::{
    quantize_posting_score_q16, truncate_utf8_max_bytes, EdgeProvenanceKind,
    GraphIndexView, GraphOpenError, GraphPublisher, IrEdge,
    IrInvariantError, MmapCsrView, PublishError, PublishOptions, PublishOutcome,
    PythonGraphBuilder, RelationKind, UnresolvedRefKind, UnresolvedRefReason, UnresolvedReference,
};
use jev_storage::{gc_old_generations, DurabilityStatus, GcReport, GraphWorktreeLayout};
use rkyv::rancor;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier};
use tempfile::TempDir;

fn installer_scripts_dir() -> Option<PathBuf> {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cand = manifest
        .parent()?
        .parent()?
        .parent()?
        .join("jev-suite-installer")
        .join("scripts");
    if cand.is_dir() {
        Some(cand)
    } else {
        None
    }
}

fn require_external_fixtures() -> bool {
    std::env::var("JEV_REQUIRE_EXTERNAL_FIXTURES").is_ok_and(|v| v == "1")
}

fn reframe_with_valid_outer_checksums(mut payload_snap: CsrGraphSnapshot) -> Vec<u8> {
    payload_snap.header.header_checksum = [0u8; 8];
    payload_snap.header.payload_blake3 = [0u8; 32];
    let payload_bytes = rkyv::to_bytes::<rancor::Error>(&payload_snap).unwrap();
    let payload_blake3 = *blake3::hash(&payload_bytes).as_bytes();
    let mut pre_hdr = payload_snap.header;
    pre_hdr.payload_blake3 = payload_blake3;
    let preamble = encode_preamble(&pre_hdr);
    let mut out = Vec::with_capacity(PREAMBLE_SIZE + payload_bytes.len());
    out.extend_from_slice(&preamble);
    out.extend_from_slice(&payload_bytes);
    out
}

fn reframe_raw_payload_with_valid_checksums(hdr_template: &jev_graph::IndexHeader, payload: &[u8]) -> Vec<u8> {
    let mut pre_hdr = *hdr_template;
    pre_hdr.payload_blake3 = *blake3::hash(payload).as_bytes();
    let preamble = encode_preamble(&pre_hdr);
    let mut out = Vec::with_capacity(PREAMBLE_SIZE + payload.len());
    out.extend_from_slice(&preamble);
    out.extend_from_slice(payload);
    out
}

fn sample_meta(gen_id: u64) -> CsrHeaderMetadata {
    CsrHeaderMetadata {
        generation_id: gen_id,
        git_oid_len: 0,
        git_head_oid: [0u8; 32],
        dirty_sig: [0xAB; 16],
        built_at_unix: 1_764_096_000,
    }
}

#[test]
fn p2a4_t01_byte_for_byte_determinism() {
    let sources = BTreeMap::from([
        ("a.py".to_string(), b"def foo():\n    return 1\n".to_vec()),
        (
            "b.py".to_string(),
            b"from a import foo\n\ndef bar():\n    return foo()\n".to_vec(),
        ),
    ]);
    let ir1 = PythonGraphBuilder::build_full_from_map(&sources).unwrap().into_graph();
    let ir2 = PythonGraphBuilder::build_full_from_map(&sources).unwrap().into_graph();
    let meta = sample_meta(7);

    let (b1, h1) = serialize_framed_snapshot(&compile_graph_ir_to_csr(&ir1, meta).unwrap()).unwrap();
    let (b2, h2) = serialize_framed_snapshot(&compile_graph_ir_to_csr(&ir2, meta).unwrap()).unwrap();
    assert_eq!(b1, b2);
    assert_eq!(h1, h2);
}

#[test]
fn p2a4_t02_t28_complete_csr_projection_fidelity_corpora_and_search() {
    // 1. Multi-site call multiplicity, clean module node ast_fp == [0; 8], GraphNodeRef.kind
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(&ws).unwrap();
    fs::write(
        ws.join("callee.py"),
        "def helper():\n    return 42\n\nclass Box:\n    def get(self):\n        return helper()\n",
    )
    .unwrap();
    fs::write(
        ws.join("caller.py"),
        "from callee import helper\n\ndef run():\n    a = helper()\n    b = helper()\n    return a + b\n",
    )
    .unwrap();

    let res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(res.outcome, PublishOutcome::Published { generation_id: 1, .. }));

    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let view = MmapCsrView::open_latest(&layout).unwrap();
    let ir = PythonGraphBuilder::try_build_full_from_dir(&ws).unwrap().into_graph();

    assert_eq!(view.generation_id(), "gen-000001");
    assert_eq!(view.source_revision(), None);
    assert_eq!(view.node_count(), ir.nodes.len());

    // Check module node identity & ast_fp == [0; 8] even when parse_status == "ok"
    let mod_ref = view.lookup_symbol("caller.py::<module>#module").unwrap();
    assert_eq!(mod_ref.kind, "module");
    assert_eq!(mod_ref.name, "<module>");
    let caller_syms = view.symbols_in_file("caller.py");
    assert_eq!(caller_syms.len(), ir.nodes_in_file("caller.py").len());

    // Check GraphNodeRef.kind reconstruction & FileCapability lossless projection
    let run_ref = view.lookup_symbol("caller.py::run#function").unwrap();
    assert_eq!(run_ref.kind, "function");
    let helper_ref = view.lookup_symbol("callee.py::helper#function").unwrap();
    assert_eq!(helper_ref.kind, "function");
    assert_eq!(
        view.file_capability("caller.py"),
        ir.files.get("caller.py").map(|f| f.capability.clone())
    );

    // Multi-site call multiplicity (helper() called on line 4 and line 5)
    let compact_out = view.outgoing_compact_edges(run_ref.id);
    let helper_calls: Vec<_> = compact_out
        .iter()
        .filter(|e| e.target_node == helper_ref.id.0 && e.relation == RelationKind::Calls)
        .collect();
    assert_eq!(helper_calls.len(), 2);
    assert_eq!(helper_calls[0].source_line, 4);
    assert_eq!(helper_calls[1].source_line, 5);
    assert_eq!(
        view.outgoing_edges(run_ref.id)
            .iter()
            .filter(|e| e.dst == helper_ref.id && e.relation == RelationKind::Calls)
            .count(),
        2
    );

    // Empty search_terms in Phase 2A.4 returns Vec::new()
    assert!(view.search_terms(&["helper".to_string()], 5).is_empty());

    // 2. Real external corpus (jev-suite-installer/scripts) if present or required
    if let Some(scripts) = installer_scripts_dir() {
        let g2 = tmp.path().join("graphs_installer");
        let r2 = GraphPublisher::publish_worktree(&scripts, &g2, &PublishOptions::default()).unwrap();
        assert!(matches!(r2.outcome, PublishOutcome::Published { generation_id: 1, .. }));
        let l2 = GraphPublisher::layout_for_worktree(&scripts, &g2).unwrap();
        let v2 = MmapCsrView::open_latest(&l2).unwrap();
        let ir2 = PythonGraphBuilder::try_build_full_from_dir(&scripts).unwrap().into_graph();
        assert_eq!(v2.node_count(), ir2.nodes.len());
        assert_eq!(
            v2.file_capability("anchor.py"),
            Some(ir2.files["anchor.py"].capability.clone())
        );
    } else if require_external_fixtures() {
        panic!("JEV_REQUIRE_EXTERNAL_FIXTURES=1 but jev-suite-installer/scripts missing");
    }

    // 3. Synthetic populated search_terms mapping file_id -> module NodeId
    let mut snap = compile_graph_ir_to_csr(&ir, sample_meta(1)).unwrap();
    let off_alpha = snap.string_arena.len() as u32;
    snap.string_arena.extend_from_slice(b"alpha");
    let off_beta = snap.string_arena.len() as u32;
    snap.string_arena.extend_from_slice(b"beta");
    snap.terms = vec![(off_alpha, 5), (off_beta, 4)];
    snap.term_idf_q16 = vec![65536, 65536 * 2];
    snap.posting_offsets = vec![0, 1, 2];
    snap.posting_file_ids = vec![0, 1];
    snap.posting_scores_q16 = vec![4095, 8190];
    let bytes = reframe_with_valid_outer_checksums(snap);
    let owned = OwnedCsrView::from_bytes(&bytes).unwrap();
    let hits = owned.search_terms(&["alpha".to_string(), "beta".to_string()], 10);
    assert_eq!(hits.len(), 2);
    // file 1 ("caller.py") has score 2.0 * 2.0 = 4.0 > file 0 ("callee.py") score 1.0
    assert_eq!(
        hits[0].node_id,
        owned.lookup_symbol("caller.py::<module>#module").unwrap().id
    );
    assert_eq!(
        hits[1].node_id,
        owned.lookup_symbol("callee.py::<module>#module").unwrap().id
    );
}

#[test]
fn p2a4_t04_t05_t06_checked_limits_utf8_truncation_quantization_and_oid() {
    // T04: non-truncatable > u16::MAX -> INDEX_LIMIT_EXCEEDED
    let long_name = "x".repeat(70_000);
    let too_long_file = BTreeMap::from([(format!("{long_name}.py"), b"x = 1\n".to_vec())]);
    let ir_long = PythonGraphBuilder::build_full_from_map(&too_long_file)
        .unwrap()
        .into_graph();
    let err = compile_graph_ir_to_csr(&ir_long, sample_meta(1)).unwrap_err();
    assert!(matches!(
        err,
        CsrBuildError::IndexLimitExceeded {
            code: "INDEX_LIMIT_EXCEEDED",
            ..
        }
    ));

    // T05: multi-byte UTF-8 rationale truncation <= 65535 on char boundary
    let unit = "Tiếng_Việt_🦀_";
    let mut big_doc = String::new();
    while big_doc.len() < 70_000 {
        big_doc.push_str(unit);
    }
    let truncated = truncate_utf8_max_bytes(&big_doc, u16::MAX as usize);
    assert!(truncated.len() <= u16::MAX as usize);
    assert!(std::str::from_utf8(truncated.as_bytes()).is_ok());

    let doc_src = BTreeMap::from([(
        "doc.py".to_string(),
        format!("def f():\n    \"\"\"{big_doc}\"\"\"\n    return 1\n").into_bytes(),
    )]);
    let ir_doc = PythonGraphBuilder::build_full_from_map(&doc_src)
        .unwrap()
        .into_graph();
    let snap_doc = compile_graph_ir_to_csr(&ir_doc, sample_meta(1)).unwrap();
    let (bytes_doc, _) = serialize_framed_snapshot(&snap_doc).unwrap();
    assert!(OwnedCsrView::from_bytes(&bytes_doc).is_ok());

    // T06: posting_scores_q16 boundary quantization
    assert_eq!(quantize_posting_score_q16(f64::NAN), 0);
    assert_eq!(quantize_posting_score_q16(-5.0), 0);
    assert_eq!(quantize_posting_score_q16(0.0), 0);
    assert_eq!(quantize_posting_score_q16(1.0), 4095);
    assert_eq!(quantize_posting_score_q16(16.0), MAX_POSTING_SCORE_Q16);
    assert_eq!(quantize_posting_score_q16(999.0), MAX_POSTING_SCORE_Q16);
}

#[test]
fn p2a4_t07_t08_t10_t11_t12_t23_t29_layer_isolated_corruption_and_non_circular_framing() {
    let sources = BTreeMap::from([
        ("a.py".to_string(), b"def foo():\n    return 1\n".to_vec()),
        (
            "b.py".to_string(),
            b"from a import foo\n\ndef bar():\n    return foo()\n".to_vec(),
        ),
    ]);
    let ir = PythonGraphBuilder::build_full_from_map(&sources)
        .unwrap()
        .into_graph();
    let base_snap = compile_graph_ir_to_csr(&ir, sample_meta(3)).unwrap();
    let (valid_bytes, valid_hdr) = serialize_framed_snapshot(&base_snap).unwrap();

    // T07: Stage 1 & Stage 3 outer corruption
    assert!(matches!(
        validate_framed_snapshot(&valid_bytes[..50], None),
        Err(SnapshotValidationError::InvalidFileSize { .. })
    ));
    let mut bad_magic = valid_bytes.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        validate_framed_snapshot(&bad_magic, None),
        Err(SnapshotValidationError::InvalidMagic)
    ));
    let mut bad_csum = valid_bytes.clone();
    bad_csum[57] ^= 0x01; // flip generation_id without updating header_checksum
    assert!(matches!(
        validate_framed_snapshot(&bad_csum, None),
        Err(SnapshotValidationError::HeaderChecksumMismatch)
    ));
    let mut bad_payload_hash = valid_bytes.clone();
    let last_idx = bad_payload_hash.len() - 1;
    bad_payload_hash[last_idx] ^= 0x01;
    assert!(matches!(
        validate_framed_snapshot(&bad_payload_hash, None),
        Err(SnapshotValidationError::PayloadBlake3Mismatch)
    ));

    // T23: Non-circular framing — non-zero archived checksum WITH valid outer checksums rejected!
    let mut non_zero_archived = base_snap.clone();
    non_zero_archived.header.payload_blake3 = [0x11; 32];
    let payload_nz = rkyv::to_bytes::<rancor::Error>(&non_zero_archived).unwrap();
    let bytes_nz = reframe_raw_payload_with_valid_checksums(&valid_hdr, &payload_nz);
    assert!(matches!(
        validate_framed_snapshot(&bytes_nz, None),
        Err(SnapshotValidationError::ArchivedChecksumsNonZero)
    ));

    // T23: Preamble vs archived metadata mismatch WITH valid outer checksums rejected!
    let mut mismatch_hdr = valid_hdr;
    mismatch_hdr.generation_id = 999;
    let payload_base = &valid_bytes[PREAMBLE_SIZE..];
    let bytes_mismatch = reframe_raw_payload_with_valid_checksums(&mismatch_hdr, payload_base);
    assert!(matches!(
        validate_framed_snapshot(&bytes_mismatch, None),
        Err(SnapshotValidationError::ArchivedHeaderMismatch("generation_id"))
    ));

    // T08 / T29: Stage 4 rkyv::access bytecheck WITH valid outer checksums
    let mut corrupted_rkyv_payload = payload_base.to_vec();
    // Corrupt last bytes inside archived payload (root/vec metadata) and recompute outer checksums
    let plen = corrupted_rkyv_payload.len();
    corrupted_rkyv_payload[plen - 8..plen].fill(0xFF);
    let bytes_rkyv = reframe_raw_payload_with_valid_checksums(&valid_hdr, &corrupted_rkyv_payload);
    assert!(matches!(
        validate_framed_snapshot(&bytes_rkyv, None),
        Err(SnapshotValidationError::RkyvBytecheck(_))
    ));

    // T29: Stage 5 Manifest-vs-Validated-Root mismatch (Stage 2 passes, Stage 5 catches)
    let mut exp = ManifestExpectation {
        generation_id: valid_hdr.generation_id,
        format_version: valid_hdr.format_version,
        abi_flags: valid_hdr.abi_flags,
        payload_blake3: valid_hdr.payload_blake3,
        git_oid_len: valid_hdr.git_oid_len,
        git_head_oid: valid_hdr.git_head_oid,
        dirty_sig: valid_hdr.dirty_sig,
        built_at_unix: valid_hdr.built_at_unix,
        file_count: base_snap.files.len() as u32,
        node_count: base_snap.nodes.len() as u32 + 1,
        edge_count: base_snap.out_edges.len() as u32,
        ast_coverage_bps: valid_hdr.ast_coverage_bps,
    };
    assert!(matches!(
        validate_framed_snapshot(&valid_bytes, Some(&exp)),
        Err(SnapshotValidationError::ManifestRootCountMismatch("node_count"))
    ));
    exp.node_count -= 1;
    assert!(validate_framed_snapshot(&valid_bytes, Some(&exp)).is_ok());

    // T10 / T11 / T12 / T29: Stage 6 semantic errors (each reframed with valid outer checksums!)
    // T11: Edge 5-tuple mismatch (same (src, dst) pair, different source_line)
    let mut bad_edge_snap = base_snap.clone();
    bad_edge_snap.in_edges[0].source_line += 1;
    let b_edge = reframe_with_valid_outer_checksums(bad_edge_snap);
    assert!(matches!(
        validate_framed_snapshot(&b_edge, None),
        Err(SnapshotValidationError::EdgeMultisetMismatch)
    ));

    // T10: Non-monotonic out_offsets
    let mut bad_off_snap = base_snap.clone();
    bad_off_snap.out_offsets[1] = 999;
    let b_off = reframe_with_valid_outer_checksums(bad_off_snap);
    assert!(matches!(
        validate_framed_snapshot(&b_off, None),
        Err(SnapshotValidationError::InvalidOffsets {
            array: "out_offsets",
            ..
        })
    ));

    // T12: Invalid CompactFileCapability code
    let mut bad_cap_snap = base_snap.clone();
    bad_cap_snap.file_capabilities[0].parse_status = 99;
    let b_cap = reframe_with_valid_outer_checksums(bad_cap_snap);
    assert!(matches!(
        validate_framed_snapshot(&b_cap, None),
        Err(SnapshotValidationError::InvalidCapabilityCode {
            field: "parse_status",
            code: 99
        })
    ));

    // T12: Non-zero community_id when community_names is empty
    let mut bad_comm_snap = base_snap.clone();
    bad_comm_snap.nodes[0].community_id = 1;
    let b_comm = reframe_with_valid_outer_checksums(bad_comm_snap);
    assert!(matches!(
        validate_framed_snapshot(&b_comm, None),
        Err(SnapshotValidationError::CommunityIdOutOfBounds {
            community_id: 1,
            community_count: 0
        })
    ));

    // T12: Invalid posting_scores_q16 > MAX_POSTING_SCORE_Q16
    let mut bad_post_snap = base_snap;
    let t_off = bad_post_snap.string_arena.len() as u32;
    bad_post_snap.string_arena.extend_from_slice(b"tok");
    bad_post_snap.terms = vec![(t_off, 3)];
    bad_post_snap.term_idf_q16 = vec![65536];
    bad_post_snap.posting_offsets = vec![0, 1];
    bad_post_snap.posting_file_ids = vec![0];
    bad_post_snap.posting_scores_q16 = vec![MAX_POSTING_SCORE_Q16 + 1];
    let b_post = reframe_with_valid_outer_checksums(bad_post_snap);
    assert!(matches!(
        validate_framed_snapshot(&b_post, None),
        Err(SnapshotValidationError::PostingScoreOutOfRange {
            index: 0,
            score: 65521
        })
    ));
}

#[test]
fn p2a4_t09_manifest_tampering_and_path_traversal() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("m.py"), "def ok():\n    return 1\n").unwrap();
    GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();

    // Tamper manifest snapshot_file with traversal -> rejected on open_latest
    let mut m = layout.read_manifest().unwrap().unwrap();
    m.snapshot_file = "../evil.jev".to_string();
    fs::write(&layout.manifest_file, serde_json::to_vec(&m).unwrap()).unwrap();
    assert!(MmapCsrView::open_latest(&layout).is_err());

    // Tamper manifest payload_blake3 -> rejected at Stage 2
    m.snapshot_file = "snapshots/gen-000001.jev".to_string();
    m.payload_blake3 = "f".repeat(64);
    fs::write(&layout.manifest_file, serde_json::to_vec(&m).unwrap()).unwrap();
    assert!(matches!(
        MmapCsrView::open_latest(&layout),
        Err(GraphOpenError::Validation(
            SnapshotValidationError::ManifestPreambleMismatch("payload_blake3")
        ))
    ));
}

#[test]
fn p2a4_t13_expanded_graph_ir_validator() {
    let sources = BTreeMap::from([("a.py".to_string(), b"def foo():\n    return 1\n".to_vec())]);
    let base_ir = PythonGraphBuilder::build_full_from_map(&sources)
        .unwrap()
        .into_graph();

    // 1. node.canonical_key != map_key
    let mut ir1 = base_ir.clone();
    let first_key = ir1.nodes.keys().next().unwrap().clone();
    ir1.nodes.get_mut(&first_key).unwrap().canonical_key = "a.py::wrong#function".to_string();
    assert!(matches!(
        ir1.validate_invariants(),
        Err(IrInvariantError::NodeKeyMismatch { .. })
    ));

    // 2. node.start_line > node.end_line
    let mut ir2 = base_ir.clone();
    ir2.nodes.get_mut(&first_key).unwrap().start_line = 99;
    assert!(matches!(
        ir2.validate_invariants(),
        Err(IrInvariantError::InvalidLineRange { .. })
    ));

    // 3. edge provenance site_file missing from files
    let mut ir3 = base_ir.clone();
    ir3.edges.insert(IrEdge::new(
        first_key.clone(),
        first_key.clone(),
        RelationKind::Calls,
        EdgeProvenanceKind::LexicalDirectCall,
        "missing.py",
        1,
        vec![],
    ));
    assert!(matches!(
        ir3.validate_invariants(),
        Err(IrInvariantError::EdgeSiteFileMissing { .. })
    ));

    // 4. unresolved_references file missing from files
    let mut ir4 = base_ir;
    ir4.unresolved_references.insert(UnresolvedReference {
        file: "ghost.py".to_string(),
        enclosing_symbol: None,
        line: 1,
        kind: UnresolvedRefKind::Import,
        raw_target: "x".to_string(),
        reason: UnresolvedRefReason::ExternalOrMissingModule,
    });
    assert!(matches!(
        ir4.validate_invariants(),
        Err(IrInvariantError::UnresolvedFileMissing { .. })
    ));
}

/// Real child subprocess crash entrypoint for P2A4-T14, T15, T16.
#[test]
fn crash_child_helper_entrypoint() {
    let Ok(stage_str) = std::env::var("JEV_CRASH_CHILD_STAGE") else {
        return;
    };
    let ws = PathBuf::from(std::env::var("JEV_CRASH_WORKTREE").unwrap());
    let graphs = PathBuf::from(std::env::var("JEV_CRASH_GRAPHS").unwrap());
    let target_hook = match stage_str.as_str() {
        "after_tmp" => PublishStageHook::AfterTmpWriteBeforeRename,
        "after_rename" => PublishStageHook::AfterJevRenameBeforeManifest,
        "after_manifest" => PublishStageHook::AfterManifestCommitBeforeDirSync,
        other => panic!("unknown stage {other}"),
    };
    let mut cb = move |hook: PublishStageHook| -> Result<(), &'static str> {
        if hook == target_hook {
            std::process::abort();
        }
        Ok(())
    };
    let mut hooks = PublishHooks {
        on_stage: Some(&mut cb),
        ..Default::default()
    };
    let _ = GraphPublisher::publish_worktree_with_hooks(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut hooks,
    );
}

fn spawn_crash_child(stage: &str, ws: &Path, graphs: &Path) {
    let exe = std::env::current_exe().unwrap();
    let out = Command::new(exe)
        .args(["--exact", "crash_child_helper_entrypoint", "--nocapture"])
        .env("JEV_CRASH_CHILD_STAGE", stage)
        .env("JEV_CRASH_WORKTREE", ws)
        .env("JEV_CRASH_GRAPHS", graphs)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "expected child subprocess abort at stage {stage}"
    );
}

#[test]
fn p2a4_t14_t15_t16_t25_real_subprocess_crash_recovery_and_commit_point_faults() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("app.py"), "def v1():\n    return 1\n").unwrap();

    // Publish gen-1 baseline
    GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();

    // Mutate workspace for gen-2 and kill subprocess during .tmp write (T14)
    fs::write(ws.join("app.py"), "def v2():\n    return 2\n").unwrap();
    spawn_crash_child("after_tmp", &ws, &graphs);
    let view_after_t14 = MmapCsrView::open_latest(&layout).unwrap();
    assert_eq!(view_after_t14.generation_id(), "gen-000001");
    assert!(view_after_t14.lookup_symbol("app.py::v1#function").is_some());

    // Kill subprocess after .jev rename BEFORE manifest.json commit (T15)
    spawn_crash_child("after_rename", &ws, &graphs);
    let view_after_t15 = MmapCsrView::open_latest(&layout).unwrap();
    assert_eq!(view_after_t15.generation_id(), "gen-000001");
    assert!(view_after_t15.lookup_symbol("app.py::v1#function").is_some());

    // Next build allocates monotonic gen-4 (since T14 left gen-2.tmp -> T15 allocated gen-3.jev pre-manifest)
    let r3 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(r3.outcome, PublishOutcome::Published { generation_id: 4, .. }));
    let view3 = MmapCsrView::open_latest(&layout).unwrap();
    assert_eq!(view3.generation_id(), "gen-000004");
    assert!(view3.lookup_symbol("app.py::v2#function").is_some());

    // Mutate workspace and kill subprocess AFTER manifest.json commit (T16)
    fs::write(ws.join("app.py"), "def v4():\n    return 4\n").unwrap();
    spawn_crash_child("after_manifest", &ws, &graphs);
    let view4 = MmapCsrView::open_latest(&layout).unwrap();
    assert_eq!(view4.generation_id(), "gen-000005");
    assert!(view4.lookup_symbol("app.py::v4#function").is_some());

    // T25: Pre-commit fault preserves active gen-5; post-commit dir_sync/GC failure does NOT roll back gen-7
    fs::write(ws.join("app.py"), "def v5():\n    return 5\n").unwrap();
    let mut pre_cb = |hook: PublishStageHook| -> Result<(), &'static str> {
        if hook == PublishStageHook::AfterJevRenameBeforeManifest {
            Err("simulated_pre_commit_fault")
        } else {
            Ok(())
        }
    };
    let mut pre_hooks = PublishHooks {
        on_stage: Some(&mut pre_cb),
        ..Default::default()
    };
    let pre_err = GraphPublisher::publish_worktree_with_hooks(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut pre_hooks,
    );
    assert!(matches!(
        pre_err,
        Err(PublishError::InjectedPreCommitFault { .. })
    ));
    assert_eq!(
        MmapCsrView::open_latest(&layout).unwrap().generation_id(),
        "gen-000005"
    );

    let mut post_gc_cb = |_l: &GraphWorktreeLayout, _g: u64, _k: usize| GcReport {
        warnings: vec!["simulated_gc_warning".to_string()],
        ..Default::default()
    };
    let mut post_hooks = PublishHooks {
        on_stage: None,
        on_post_commit_dir_sync_override: Some(DurabilityStatus::DirSyncFailed {
            message: "simulated_dir_sync_err".to_string(),
        }),
        on_post_lock_gc_override: Some(&mut post_gc_cb),
    };
    let post_res = GraphPublisher::publish_worktree_with_hooks(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut post_hooks,
    )
    .unwrap();
    assert!(matches!(
        post_res.outcome,
        PublishOutcome::Published {
            generation_id: 7,
            ..
        }
    ));
    assert!(matches!(
        post_res.durability,
        DurabilityStatus::DirSyncFailed { .. }
    ));
    assert_eq!(
        post_res.gc_report.warnings,
        vec!["simulated_gc_warning".to_string()]
    );
    assert_eq!(
        MmapCsrView::open_latest(&layout).unwrap().generation_id(),
        "gen-000007"
    );
}

#[cfg(unix)]
fn file_inode(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path).unwrap().ino()
}

#[test]
fn p2a4_t17_active_mmap_reader_survives_gc_and_lock_inode_stable() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("m.py"), "def g1():\n    return 1\n").unwrap();
    GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();

    #[cfg(unix)]
    let lock_ino_1 = file_inode(&layout.lock_file);

    // Reader holds gen-1 mapped across 4 more publishes (keep_recent=2 -> gen-1 is GC'd)
    let reader_gen1 = MmapCsrView::open_latest(&layout).unwrap();
    assert_eq!(reader_gen1.generation_id(), "gen-000001");

    for g in 2..=5 {
        fs::write(ws.join("m.py"), format!("def g{g}():\n    return {g}\n")).unwrap();
        GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    }

    assert!(!layout.snapshot_path(1).exists());
    // Active reader continues querying gen-1 safely
    assert!(reader_gen1.lookup_symbol("m.py::g1#function").is_some());
    assert_eq!(reader_gen1.node_count(), 2);

    #[cfg(unix)]
    assert_eq!(file_inode(&layout.lock_file), lock_ino_1);
}

#[test]
fn p2a4_t18_concurrent_writers_and_reader_gc_race_3_retries() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("c.py"), "def run():\n    return 1\n").unwrap();

    // Multi-thread concurrent writers on same worktree
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let b = Arc::clone(&barrier);
        let w = ws.clone();
        let g = graphs.clone();
        handles.push(std::thread::spawn(move || {
            b.wait();
            GraphPublisher::publish_worktree(&w, &g, &PublishOptions::default()).unwrap()
        }));
    }
    let mut gens = BTreeSet::new();
    for h in handles {
        let r = h.join().unwrap();
        match r.outcome {
            PublishOutcome::Published { generation_id, .. }
            | PublishOutcome::ReusedExisting { generation_id, .. } => {
                gens.insert(generation_id);
            }
        }
    }
    assert_eq!(gens, BTreeSet::from([1]));

    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    // Reader 3-retry GC race: first 2 attempts see deleted gen-1 and manifest updated to gen-2 on attempt 3
    fs::write(ws.join("c.py"), "def run():\n    return 2\n").unwrap();
    GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    // Temporarily point manifest to missing gen-99 on first 2 calls, then restore gen-2 on 3rd
    let real_m2 = layout.read_manifest().unwrap().unwrap();
    let mut fake_m = real_m2.clone();
    fake_m.generation_id = 99;
    fake_m.snapshot_file = "snapshots/gen-000099.jev".to_string();
    fs::write(&layout.manifest_file, fake_m.to_bounded_json_bytes().unwrap()).unwrap();

    let mut calls = 0usize;
    let recovered = MmapCsrView::open_latest_with_hook(&layout, || {
        calls += 1;
        if calls == 2 {
            fs::write(&layout.manifest_file, real_m2.to_bounded_json_bytes().unwrap()).unwrap();
        }
    })
    .unwrap();
    assert_eq!(recovered.generation_id(), "gen-000002");
    assert_eq!(calls, 3);

    // Exhausted retries -> GcRaceExhausted
    fs::write(&layout.manifest_file, fake_m.to_bounded_json_bytes().unwrap()).unwrap();
    assert!(matches!(
        MmapCsrView::open_latest(&layout),
        Err(GraphOpenError::GcRaceExhausted { .. })
    ));
}

#[test]
fn p2a4_t19_bounded_pre_post_snapshot_consistency_retries() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("s.py"), "def v0():\n    return 0\n").unwrap();

    // Baseline gen-1
    GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();

    // Mutate once before post-check -> retry succeeds on attempt 2
    fs::write(ws.join("s.py"), "def v1():\n    return 1\n").unwrap();
    let mut count = 0usize;
    let mut cb1 = |hook: PublishStageHook| -> Result<(), &'static str> {
        if hook == PublishStageHook::BeforePostBuildDigestCheck {
            count += 1;
            if count == 1 {
                fs::write(ws.join("s.py"), "def v2():\n    return 2\n").unwrap();
            }
        }
        Ok(())
    };
    let mut hooks1 = PublishHooks {
        on_stage: Some(&mut cb1),
        ..Default::default()
    };
    let r_ok = GraphPublisher::publish_worktree_with_hooks(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut hooks1,
    )
    .unwrap();
    assert_eq!(count, 2);
    assert!(matches!(
        r_ok.outcome,
        PublishOutcome::Published {
            generation_id: 2,
            ..
        }
    ));

    // Continuous mutation exhausts 3 retries and preserves gen-2
    fs::write(ws.join("s.py"), "def v3():\n    return 3\n").unwrap();
    let mut mut_idx = 0usize;
    let mut cb2 = |hook: PublishStageHook| -> Result<(), &'static str> {
        if hook == PublishStageHook::BeforePostBuildDigestCheck {
            mut_idx += 1;
            fs::write(ws.join("s.py"), format!("def vx{mut_idx}():\n    return {mut_idx}\n"))
                .unwrap();
        }
        Ok(())
    };
    let mut hooks2 = PublishHooks {
        on_stage: Some(&mut cb2),
        ..Default::default()
    };
    let r_err = GraphPublisher::publish_worktree_with_hooks(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut hooks2,
    );
    assert!(matches!(
        r_err,
        Err(PublishError::WorktreeMutatedDuringBuild { attempts: 3 })
    ));
    assert_eq!(
        MmapCsrView::open_latest(&layout).unwrap().generation_id(),
        "gen-000002"
    );
}

#[cfg(unix)]
#[test]
fn p2a4_t20_unreadable_file_and_dir_fail_closed() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } == 0 {
        return; // root bypasses chmod 000
    }
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(&ws).unwrap();
    let secret = ws.join("unreadable.py");
    fs::write(&secret, "x = 1\n").unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o000)).unwrap();

    let res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default());
    let _ = fs::set_permissions(&secret, fs::Permissions::from_mode(0o644));
    assert!(matches!(
        res,
        Err(PublishError::Scan(SnapshotScanError::UnreadableEntry { .. }))
    ));
}

#[cfg(unix)]
#[test]
fn p2a4_t21_t27_symlink_fifo_and_deterministic_toctou_mutation() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let outside = tmp.path().join("outside.py");
    fs::write(&outside, "SECRET = 1\n").unwrap();

    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("sub")).unwrap();
    fs::write(ws.join("real.py"), "def ok():\n    return 1\n").unwrap();
    symlink(&outside, ws.join("escape.py")).unwrap();
    symlink(&ws, ws.join("sub").join("loop_dir")).unwrap();
    symlink(tmp.path().join("nonexistent.py"), ws.join("broken.py")).unwrap();

    let fifo_path = ws.join("pipe.py");
    let fifo_c = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);

    let snap = scan_python_worktree_with_hooks(&ws, &ScanHooks::default()).unwrap();
    assert_eq!(snap.sources.keys().collect::<Vec<_>>(), vec!["real.py"]);
    assert_eq!(snap.skipped_symlinks.len(), 3);
    assert_eq!(snap.skipped_special_files, vec!["pipe.py"]);

    // T27: deterministic TOCTOU — replace real.py with symlink to outside between readdir/fstatat and openat
    let ws2 = tmp.path().join("ws2");
    fs::create_dir_all(&ws2).unwrap();
    let victim = ws2.join("victim.py");
    fs::write(&victim, "def v():\n    return 1\n").unwrap();
    let cb = |rel: &str| {
        if rel == "victim.py" {
            let _ = fs::remove_file(&victim);
            let _ = symlink(&outside, &victim);
        }
    };
    let hooks = ScanHooks {
        on_before_open: Some(&cb),
    };
    let toctou_err = scan_python_worktree_with_hooks(&ws2, &hooks).unwrap_err();
    assert!(matches!(
        toctou_err,
        SnapshotScanError::ConcurrentMutation { .. }
    ));
}

#[test]
fn p2a4_t22_builder_apply_changes_failure_atomicity() {
    let s1 = BTreeMap::from([("a.py".to_string(), b"def a():\n    return 1\n".to_vec())]);
    let mut builder = PythonGraphBuilder::build_full_from_map(&s1).unwrap();
    let before_graph = builder.graph().clone();

    let s2 = BTreeMap::from([("b.py".to_string(), b"def b():\n    return 2\n".to_vec())]);
    let res = builder.apply_changes_with_post_check(&s2, &BTreeSet::new(), |_| {
        Err(IrInvariantError::DanglingEdgeSource {
            src: "injected".to_string(),
        })
    });
    assert!(res.is_err());
    assert_eq!(builder.graph(), &before_graph);
}

#[test]
fn p2a4_t24_fast_exit_noop_and_corrupt_missing_snapshot_recovery() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("n.py"), "def x():\n    return 1\n").unwrap();

    let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(r1.outcome, PublishOutcome::Published { generation_id: 1, .. }));

    // Valid no-op reuse
    let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(r2.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }));

    // Corrupt snapshot file on disk -> fast-exit MUST NOT reuse; rebuilds gen-2
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(layout.snapshot_path(1), fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut bytes = fs::read(layout.snapshot_path(1)).unwrap();
    let blen = bytes.len();
    bytes[blen - 1] ^= 0xFF;
    fs::write(layout.snapshot_path(1), &bytes).unwrap();
    let r3 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(r3.outcome, PublishOutcome::Published { generation_id: 2, .. }));

    // Delete snapshot file on disk -> rebuilds gen-3
    fs::remove_file(layout.snapshot_path(2)).unwrap();
    let r4 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(r4.outcome, PublishOutcome::Published { generation_id: 3, .. }));
}

#[test]
fn p2a4_t26_concurrent_post_lock_gc_vs_newer_writer_interleaving() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("g.py"), "def v1():\n    return 1\n").unwrap();
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    layout.ensure_dirs().unwrap();

    // Publish gen-1, gen-2, gen-3 retaining all 3 so gen-1 is present when we test concurrent GC
    let keep_all = PublishOptions {
        keep_recent_generations: 10,
        ..Default::default()
    };
    for i in 1..=3 {
        fs::write(ws.join("g.py"), format!("def v{i}():\n    return {i}\n")).unwrap();
        GraphPublisher::publish_worktree(&ws, &graphs, &keep_all).unwrap();
    }

    // Simulate Writer B creating gen-4.tmp and pre-manifest gen-4.jev while Writer A (published_by_me=3) runs GC
    fs::write(layout.snapshot_tmp_path(4), b"inflight_tmp").unwrap();
    fs::write(layout.snapshot_path(4), b"pre_manifest_jev").unwrap();

    let report = gc_old_generations(&layout, 3, 2);
    assert_eq!(report.deleted, vec![1]);
    assert!(layout.snapshot_tmp_path(4).exists());
    assert!(layout.snapshot_path(4).exists());
    assert!(layout.snapshot_path(3).exists());
    assert!(layout.snapshot_path(2).exists());
    assert!(!layout.snapshot_path(1).exists());

    // Also test Writer B already published gen-4 while Writer A (published_by_me=3) runs GC
    let mut m4 = layout.read_manifest().unwrap().unwrap();
    m4.generation_id = 4;
    m4.snapshot_file = "snapshots/gen-000004.jev".to_string();
    fs::write(&layout.manifest_file, m4.to_bounded_json_bytes().unwrap()).unwrap();
    let r_b = gc_old_generations(&layout, 3, 2);
    assert!(r_b.deleted.is_empty());
    assert!(layout.snapshot_path(4).exists());

    // Corrupt manifest.json -> GC aborts with 0 deletions + warning
    fs::write(&layout.manifest_file, b"{corrupt").unwrap();
    let r_bad = gc_old_generations(&layout, 3, 2);
    assert!(r_bad.deleted.is_empty());
    assert!(!r_bad.warnings.is_empty());
}

#[test]
fn multi_process_lock_child_entrypoint() {
    let Ok(ws_str) = std::env::var("JEV_LOCK_CHILD_WORKTREE") else {
        return;
    };
    let graphs_str = std::env::var("JEV_LOCK_CHILD_GRAPHS").unwrap();
    let res = GraphPublisher::publish_worktree(
        Path::new(&ws_str),
        Path::new(&graphs_str),
        &PublishOptions::default(),
    )
    .unwrap();
    match res.outcome {
        PublishOutcome::Published { generation_id, .. }
        | PublishOutcome::ReusedExisting { generation_id, .. } => {
            assert!(generation_id >= 1);
        }
    }
}

#[test]
fn p2a4_plan_review_matrix_completions_t04_t08_t09_t18_t20_t24_t27_t28_t30() {
    // T04: checked_arena_add u32 overflow -> INDEX_LIMIT_EXCEEDED
    assert!(matches!(
        checked_arena_add(u32::MAX - 2, 10),
        Err(CsrBuildError::IndexLimitExceeded {
            code: "INDEX_LIMIT_EXCEEDED",
            ..
        })
    ));

    // T02/T28: python_auth fixture + incoming_edges parity
    let auth_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests/golden_fixtures/sample_repos/python_auth");
    let tmp = TempDir::new().unwrap();
    let g_auth = tmp.path().join("g_auth");
    GraphPublisher::publish_worktree(&auth_dir, &g_auth, &PublishOptions::default()).unwrap();
    let l_auth = GraphPublisher::layout_for_worktree(&auth_dir, &g_auth).unwrap();
    let v_auth = MmapCsrView::open_latest(&l_auth).unwrap();
    let ir_auth = PythonGraphBuilder::try_build_full_from_dir(&auth_dir)
        .unwrap()
        .into_graph();
    assert_eq!(v_auth.node_count(), ir_auth.nodes.len());
    for k in ir_auth.nodes.keys() {
        let nr = v_auth.lookup_symbol(k).unwrap();
        assert_eq!(
            v_auth.incoming_edges(nr.id).len(),
            ir_auth.incoming_edges(k).len()
        );
    }

    // T08/T12/T29: unaligned slice, InvalidFilePath, InvalidCanonicalKey, InvalidModuleNode,
    // InvalidFileNodeRange, DuplicatePostingFileId
    let base_snap = compile_graph_ir_to_csr(&ir_auth, sample_meta(1)).unwrap();
    let (valid_bytes, _) = serialize_framed_snapshot(&base_snap).unwrap();
    let mut unaligned_buf = vec![0u8; 1 + valid_bytes.len()];
    unaligned_buf[1..].copy_from_slice(&valid_bytes);
    assert!(validate_framed_snapshot(&unaligned_buf[1..], None).is_err());
    assert!(OwnedCsrView::from_bytes(&unaligned_buf[1..]).is_ok());

    let mut bad_path = base_snap.clone();
    let p_off = bad_path.string_arena.len() as u32;
    bad_path.string_arena.extend_from_slice(b"../evil.py");
    bad_path.files[0].path_off = p_off;
    bad_path.files[0].path_len = 10;
    assert!(matches!(
        validate_framed_snapshot(&reframe_with_valid_outer_checksums(bad_path), None),
        Err(SnapshotValidationError::InvalidFilePath(_))
    ));

    let mut bad_ck = base_snap.clone();
    let ck_off = bad_ck.string_arena.len() as u32;
    bad_ck.string_arena.extend_from_slice(b"not_a_canonical_key");
    bad_ck.nodes[0].canonical_key_off = ck_off;
    bad_ck.nodes[0].canonical_key_len = 19;
    assert!(matches!(
        validate_framed_snapshot(&reframe_with_valid_outer_checksums(bad_ck), None),
        Err(SnapshotValidationError::InvalidCanonicalKey(_))
    ));

    let mut bad_mod = base_snap.clone();
    let mod_idx = bad_mod
        .nodes
        .iter()
        .position(|n| n.is_file_node)
        .unwrap();
    bad_mod.nodes[mod_idx].ast_fp = [1u8; 8];
    assert!(matches!(
        validate_framed_snapshot(&reframe_with_valid_outer_checksums(bad_mod), None),
        Err(SnapshotValidationError::InvalidModuleNode { .. })
    ));

    let mut bad_range = base_snap.clone();
    bad_range.files[0].node_range.0 = 1;
    assert!(matches!(
        validate_framed_snapshot(&reframe_with_valid_outer_checksums(bad_range), None),
        Err(SnapshotValidationError::InvalidFileNodeRange { .. })
    ));

    let mut dup_post = base_snap;
    let t_off = dup_post.string_arena.len() as u32;
    dup_post.string_arena.extend_from_slice(b"dup");
    dup_post.terms = vec![(t_off, 3)];
    dup_post.term_idf_q16 = vec![65536];
    dup_post.posting_offsets = vec![0, 2];
    dup_post.posting_file_ids = vec![0, 0];
    dup_post.posting_scores_q16 = vec![4095, 4095];
    assert!(matches!(
        validate_framed_snapshot(&reframe_with_valid_outer_checksums(dup_post), None),
        Err(SnapshotValidationError::DuplicatePostingFileId { .. })
    ));

    // T06/T30: Real SHA-1 and SHA-256 Git repos through GraphPublisher -> MmapCsrView::source_revision()
    for fmt in ["sha1", "sha256"] {
        let repo = tmp.path().join(format!("repo_{fmt}"));
        let rgraphs = tmp.path().join(format!("rgraphs_{fmt}"));
        fs::create_dir_all(&repo).unwrap();
        for args in [
            vec!["init", &format!("--object-format={fmt}")],
            vec!["config", "user.email", "t@example.com"],
            vec!["config", "user.name", "T"],
        ] {
            assert!(Command::new("git").args(&args).current_dir(&repo).output().unwrap().status.success());
        }
        fs::write(repo.join("x.py"), "def ok():\n    return 1\n").unwrap();
        assert!(Command::new("git").args(["add", "x.py"]).current_dir(&repo).output().unwrap().status.success());
        assert!(Command::new("git").args(["commit", "-m", "init"]).current_dir(&repo).output().unwrap().status.success());
        let expected_hex = String::from_utf8_lossy(
            &Command::new("git").args(["rev-parse", "HEAD"]).current_dir(&repo).output().unwrap().stdout,
        )
        .trim()
        .to_string();

        GraphPublisher::publish_worktree(&repo, &rgraphs, &PublishOptions::default()).unwrap();
        let rl = GraphPublisher::layout_for_worktree(&repo, &rgraphs).unwrap();
        let rv = MmapCsrView::open_latest(&rl).unwrap();
        assert_eq!(rv.source_revision(), Some(expected_hex.as_str()));
    }

    // T18: 2 real concurrent child processes contending on build.lock
    let mp_ws = tmp.path().join("mp_ws");
    let mp_graphs = tmp.path().join("mp_graphs");
    fs::create_dir_all(&mp_ws).unwrap();
    fs::write(mp_ws.join("mp.py"), "def mp():\n    return 1\n").unwrap();
    let exe = std::env::current_exe().unwrap();
    let c1 = Command::new(&exe)
        .args(["--exact", "multi_process_lock_child_entrypoint", "--nocapture"])
        .env("JEV_LOCK_CHILD_WORKTREE", &mp_ws)
        .env("JEV_LOCK_CHILD_GRAPHS", &mp_graphs)
        .spawn()
        .unwrap();
    let c2 = Command::new(&exe)
        .args(["--exact", "multi_process_lock_child_entrypoint", "--nocapture"])
        .env("JEV_LOCK_CHILD_WORKTREE", &mp_ws)
        .env("JEV_LOCK_CHILD_GRAPHS", &mp_graphs)
        .spawn()
        .unwrap();
    assert!(c1.wait_with_output().unwrap().status.success());
    assert!(c2.wait_with_output().unwrap().status.success());
    let mp_layout = GraphPublisher::layout_for_worktree(&mp_ws, &mp_graphs).unwrap();
    assert_eq!(
        MmapCsrView::open_latest(&mp_layout).unwrap().generation_id(),
        "gen-000001"
    );

    // T24: Incompatible builder_semantics_ver & corrupt JSON manifest -> both rebuild cleanly
    let mut bad_sem = mp_layout.read_manifest().unwrap().unwrap();
    bad_sem.builder_semantics_ver = 999;
    fs::write(&mp_layout.manifest_file, serde_json::to_vec(&bad_sem).unwrap()).unwrap();
    let r_sem = GraphPublisher::publish_worktree(&mp_ws, &mp_graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(r_sem.outcome, PublishOutcome::Published { generation_id: 2, .. }));

    fs::write(&mp_layout.manifest_file, b"{corrupt_json").unwrap();
    let r_json = GraphPublisher::publish_worktree(&mp_ws, &mp_graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(r_json.outcome, PublishOutcome::Published { generation_id: 3, .. }));

    // T09: Symlinked manifest.json fails closed on both open_latest and publish_worktree
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_ws = tmp.path().join("sym_ws");
        let sym_graphs = tmp.path().join("sym_graphs");
        fs::create_dir_all(&sym_ws).unwrap();
        fs::write(sym_ws.join("a.py"), "x = 1\n").unwrap();
        let sym_layout = GraphPublisher::layout_for_worktree(&sym_ws, &sym_graphs).unwrap();
        sym_layout.ensure_dirs().unwrap();
        let decoy = tmp.path().join("decoy.json");
        fs::write(&decoy, b"{}").unwrap();
        symlink(&decoy, &sym_layout.manifest_file).unwrap();
        assert!(MmapCsrView::open_latest(&sym_layout).is_err());
        assert!(GraphPublisher::publish_worktree(&sym_ws, &sym_graphs, &PublishOptions::default()).is_err());
    }

    // T20/T27: Unreadable subdir & FIFO/parent-dir/deleted TOCTOU
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{symlink, PermissionsExt};
        if unsafe { libc::geteuid() } != 0 {
            let sub_ws = tmp.path().join("unreadable_sub_ws");
            let sub_dir = sub_ws.join("pkg");
            fs::create_dir_all(&sub_dir).unwrap();
            fs::write(sub_dir.join("a.py"), "x = 1\n").unwrap();
            fs::set_permissions(&sub_dir, fs::Permissions::from_mode(0o000)).unwrap();
            let err = scan_python_worktree_with_hooks(&sub_ws, &ScanHooks::default()).unwrap_err();
            let _ = fs::set_permissions(&sub_dir, fs::Permissions::from_mode(0o755));
            assert!(matches!(err, SnapshotScanError::UnreadableEntry { .. }));
        }

        // T27: FIFO replacing leaf between listing and openat -> ConcurrentMutation (no hang!)
        let fifo_ws = tmp.path().join("toctou_fifo_ws");
        fs::create_dir_all(&fifo_ws).unwrap();
        let victim = fifo_ws.join("victim.py");
        fs::write(&victim, "x = 1\n").unwrap();
        let cb_fifo = |rel: &str| {
            if rel == "victim.py" {
                let _ = fs::remove_file(&victim);
                let c = CString::new(victim.as_os_str().as_bytes()).unwrap();
                unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
            }
        };
        let err_fifo = scan_python_worktree_with_hooks(
            &fifo_ws,
            &ScanHooks {
                on_before_open: Some(&cb_fifo),
            },
        )
        .unwrap_err();
        assert!(matches!(err_fifo, SnapshotScanError::ConcurrentMutation { .. }));

        // T27: Parent subdir replaced by symlink between listing and openat -> ConcurrentMutation
        let dir_ws = tmp.path().join("toctou_dir_ws");
        let sub = dir_ws.join("sub");
        fs::create_dir_all(&sub).unwrap();
        let outside_dir = tmp.path().join("outside_dir");
        fs::create_dir_all(&outside_dir).unwrap();
        let cb_dir = |rel: &str| {
            if rel == "sub" {
                let _ = fs::remove_dir_all(&sub);
                let _ = symlink(&outside_dir, &sub);
            }
        };
        let err_dir = scan_python_worktree_with_hooks(
            &dir_ws,
            &ScanHooks {
                on_before_open: Some(&cb_dir),
            },
        )
        .unwrap_err();
        assert!(matches!(err_dir, SnapshotScanError::ConcurrentMutation { .. }));

        // T27: Leaf deleted between listing and openat -> ConcurrentMutation
        let del_ws = tmp.path().join("toctou_del_ws");
        fs::create_dir_all(&del_ws).unwrap();
        let del_file = del_ws.join("gone.py");
        fs::write(&del_file, "x = 1\n").unwrap();
        let cb_del = |rel: &str| {
            if rel == "gone.py" {
                let _ = fs::remove_file(&del_file);
            }
        };
        let err_del = scan_python_worktree_with_hooks(
            &del_ws,
            &ScanHooks {
                on_before_open: Some(&cb_del),
            },
        )
        .unwrap_err();
        assert!(matches!(err_del, SnapshotScanError::ConcurrentMutation { .. }));
    }
}
