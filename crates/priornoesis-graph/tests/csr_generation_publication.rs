#[cfg(feature = "lang-python")]
use priornoesis_graph::csr::{
    checked_arena_add, compile_graph_ir_to_csr, encode_preamble, serialize_framed_snapshot,
    validate_framed_snapshot, CsrBuildError, CsrGraphSnapshot, CsrHeaderMetadata,
    ManifestExpectation, OwnedCsrView, SnapshotValidationError, MAX_POSTING_SCORE_Q16,
    PREAMBLE_SIZE,
};
#[cfg(feature = "lang-python")]
use priornoesis_graph::publish::{PublishHooks, PublishStageHook};
#[cfg(any(unix, feature = "lang-python"))]
use priornoesis_graph::scanner::{scan_python_worktree_with_hooks, ScanHooks, SnapshotScanError};
#[cfg(feature = "lang-python")]
use priornoesis_graph::scanner::{ScanOptions, LANG_MASK_PYTHON};
#[cfg(feature = "lang-python")]
use priornoesis_graph::{
    quantize_posting_score_q16, truncate_utf8_max_bytes, EdgeProvenanceKind,
    GraphIndexView, GraphOpenError, GraphPublisher, IrEdge,
    IrInvariantError, MmapCsrView, PublishError, PublishOptions, PublishOutcome,
    PythonGraphBuilder, RelationKind, UnresolvedRefKind, UnresolvedRefReason, UnresolvedReference,
};
#[cfg(feature = "lang-python")]
use priornoesis_storage::{gc_old_generations, DurabilityStatus, GcReport, GraphWorktreeLayout, StorageError};
#[cfg(feature = "lang-python")]
use rkyv::rancor;
#[cfg(feature = "lang-python")]
use std::collections::{BTreeMap, BTreeSet};
#[cfg(any(unix, feature = "lang-python"))]
use std::fs;
#[cfg(feature = "lang-python")]
use std::path::{Path, PathBuf};
#[cfg(feature = "lang-python")]
use std::process::Command;
#[cfg(feature = "lang-python")]
use std::sync::{Arc, Barrier};
#[cfg(any(unix, feature = "lang-python"))]
use tempfile::TempDir;

#[cfg(feature = "lang-python")]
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

#[cfg(feature = "lang-python")]
fn require_external_fixtures() -> bool {
    std::env::var("JEV_REQUIRE_EXTERNAL_FIXTURES").is_ok_and(|v| v == "1")
}

#[cfg(feature = "lang-python")]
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

#[cfg(feature = "lang-python")]
fn reframe_raw_payload_with_valid_checksums(hdr_template: &priornoesis_graph::IndexHeader, payload: &[u8]) -> Vec<u8> {
    let mut pre_hdr = *hdr_template;
    pre_hdr.payload_blake3 = *blake3::hash(payload).as_bytes();
    let preamble = encode_preamble(&pre_hdr);
    let mut out = Vec::with_capacity(PREAMBLE_SIZE + payload.len());
    out.extend_from_slice(&preamble);
    out.extend_from_slice(payload);
    out
}

#[cfg(feature = "lang-python")]
fn sample_meta(gen_id: u64) -> CsrHeaderMetadata {
    CsrHeaderMetadata {
        generation_id: gen_id,
        git_oid_len: 0,
        git_head_oid: [0u8; 32],
        dirty_sig: [0xAB; 16],
        built_at_unix: 1_764_096_000,
    }
}

#[cfg(feature = "lang-python")]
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

#[cfg(feature = "lang-python")]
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
    let view = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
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

    // Phase 3-L0: search_terms returns exact BM25/IDF hit for "helper" on callee.py
    let helper_hits = view.search_terms(&["helper".to_string()], 5);
    assert_eq!(helper_hits.len(), 1);
    assert_eq!(
        helper_hits[0].node_id,
        view.lookup_symbol("callee.py::<module>#module").unwrap().id
    );
    let expected_helper_score = ((45_426.0_f64 / 65_536.0_f64) * (3_604.0_f64 / 4_095.0_f64)) as f32;
    assert_eq!(helper_hits[0].score.to_bits(), expected_helper_score.to_bits());

    // 2. Real external corpus (jev-suite-installer/scripts) if present or required
    // Phase 2B.4 Option A adjudication: preserve the historical Python-only CSR vs
    // PythonGraphBuilder comparison by pinning LANG_MASK_PYTHON even when lang-bash is enabled.
    if let Some(scripts) = installer_scripts_dir() {
        let g2 = tmp.path().join("graphs_installer");
        let r2 = GraphPublisher::publish_worktree_with_scan_options(
            &scripts,
            &g2,
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions {
                enabled_langs_mask: LANG_MASK_PYTHON,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert!(matches!(r2.outcome, PublishOutcome::Published { generation_id: 1, .. }));
        let l2 = GraphPublisher::layout_for_worktree(&scripts, &g2).unwrap();
        let v2 = unsafe { MmapCsrView::open_latest(&l2) }.unwrap();
        let ir2 = PythonGraphBuilder::try_build_full_from_dir(&scripts).unwrap().into_graph();
        assert_eq!(v2.node_count(), ir2.nodes.len());
        assert_eq!(
            v2.file_capability("anchor.py"),
            Some(ir2.files["anchor.py"].capability.clone())
        );
        assert_eq!(v2.file_capability("check_key.sh"), None);
        assert_eq!(v2.file_capability("setup_key.sh"), None);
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

#[cfg(feature = "lang-python")]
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

#[cfg(feature = "lang-python")]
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

#[cfg(feature = "lang-python")]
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
    assert!(unsafe { MmapCsrView::open_latest(&layout) }.is_err());

    // Tamper manifest payload_blake3 -> rejected at Stage 2
    m.snapshot_file = "snapshots/gen-000001.jev".to_string();
    m.payload_blake3 = "f".repeat(64);
    fs::write(&layout.manifest_file, serde_json::to_vec(&m).unwrap()).unwrap();
    assert!(matches!(
        unsafe { MmapCsrView::open_latest(&layout) },
        Err(GraphOpenError::Validation(
            SnapshotValidationError::ManifestPreambleMismatch("payload_blake3")
        ))
    ));
}

#[cfg(feature = "lang-python")]
#[test]
fn p2a4_t13_expanded_graph_ir_validator() {
    let sources = BTreeMap::from([("a.py".to_string(), b"def foo():\n    return 1\n".to_vec())]);
    let base_ir = PythonGraphBuilder::build_full_from_map(&sources)
        .unwrap()
        .into_graph();

    // 1. node.canonical_key != map_key
    let mut ir1 = base_ir.clone();
    let first_key = ir1.nodes.keys().next().unwrap().clone();
    std::sync::Arc::make_mut(ir1.nodes.get_mut(&first_key).unwrap()).canonical_key = "a.py::wrong#function".to_string();
    assert!(matches!(
        ir1.validate_invariants(),
        Err(IrInvariantError::NodeKeyMismatch { .. })
    ));

    // 2. node.start_line > node.end_line
    let mut ir2 = base_ir.clone();
    std::sync::Arc::make_mut(ir2.nodes.get_mut(&first_key).unwrap()).start_line = 99;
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
    ).into());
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
    }.into());
    assert!(matches!(
        ir4.validate_invariants(),
        Err(IrInvariantError::UnresolvedFileMissing { .. })
    ));
}

/// Real child subprocess crash entrypoint for P2A4-T14, T15, T16.
#[cfg(feature = "lang-python")]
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

#[cfg(feature = "lang-python")]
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

#[cfg(feature = "lang-python")]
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
    let view_after_t14 = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
    assert_eq!(view_after_t14.generation_id(), "gen-000001");
    assert!(view_after_t14.lookup_symbol("app.py::v1#function").is_some());

    // Kill subprocess after .jev rename BEFORE manifest.json commit (T15)
    spawn_crash_child("after_rename", &ws, &graphs);
    let view_after_t15 = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
    assert_eq!(view_after_t15.generation_id(), "gen-000001");
    assert!(view_after_t15.lookup_symbol("app.py::v1#function").is_some());

    // Next build allocates monotonic gen-4 (since T14 left gen-2.tmp -> T15 allocated gen-3.jev pre-manifest)
    let r3 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(r3.outcome, PublishOutcome::Published { generation_id: 4, .. }));
    let view3 = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
    assert_eq!(view3.generation_id(), "gen-000004");
    assert!(view3.lookup_symbol("app.py::v2#function").is_some());

    // Mutate workspace and kill subprocess AFTER manifest.json commit (T16)
    fs::write(ws.join("app.py"), "def v4():\n    return 4\n").unwrap();
    spawn_crash_child("after_manifest", &ws, &graphs);
    let view4 = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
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
        unsafe { MmapCsrView::open_latest(&layout) }.unwrap().generation_id(),
        "gen-000005"
    );

    let mut post_gc_called = false;
    let mut post_gc_cb = |_l: &GraphWorktreeLayout, _g: u64, _k: usize| {
        post_gc_called = true;
        GcReport {
            warnings: vec!["simulated_gc_warning".to_string()],
            ..Default::default()
        }
    };
    let mut post_hooks = PublishHooks {
        on_stage: None,
        on_post_commit_dir_sync_override: Some(DurabilityStatus::DirSyncFailed {
            message: "simulated_dir_sync_err".to_string(),
        }),
        on_post_lock_gc_override: Some(&mut post_gc_cb),
        on_finalize_tmp_override: None,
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
    assert!(!post_gc_called, "DirSyncFailed must skip GC hook invocation");
    assert!(post_res.gc_report.warnings.is_empty());
    assert_eq!(
        unsafe { MmapCsrView::open_latest(&layout) }.unwrap().generation_id(),
        "gen-000007"
    );

    // Separate confirmed-publication GC warning case: warning is surfaced without rolling back gen-8
    fs::write(ws.join("a.py"), "def f(x):\n    return x + 8\n").unwrap();
    let mut confirmed_gc_cb = |_l: &GraphWorktreeLayout, _g: u64, _k: usize| GcReport {
        warnings: vec!["simulated_gc_warning".to_string()],
        ..Default::default()
    };
    let mut confirmed_hooks = PublishHooks {
        on_stage: None,
        on_post_commit_dir_sync_override: None,
        on_post_lock_gc_override: Some(&mut confirmed_gc_cb),
        on_finalize_tmp_override: None,
    };
    let confirmed_res = GraphPublisher::publish_worktree_with_hooks(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut confirmed_hooks,
    )
    .unwrap();
    assert_eq!(confirmed_res.durability, DurabilityStatus::Confirmed);
    assert_eq!(
        confirmed_res.gc_report.warnings,
        vec!["simulated_gc_warning".to_string()]
    );
    assert_eq!(
        unsafe { MmapCsrView::open_latest(&layout) }.unwrap().generation_id(),
        "gen-000008"
    );
}

#[cfg(all(unix, feature = "lang-python"))]
fn file_inode(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path).unwrap().ino()
}

#[cfg(feature = "lang-python")]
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
    let reader_gen1 = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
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

#[cfg(feature = "lang-python")]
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
    let recovered = unsafe { MmapCsrView::open_latest_with_hook(&layout, || {
        calls += 1;
        if calls == 2 {
            fs::write(&layout.manifest_file, real_m2.to_bounded_json_bytes().unwrap()).unwrap();
        }
    }) }
    .unwrap();
    assert_eq!(recovered.generation_id(), "gen-000002");
    assert_eq!(calls, 3);

    // Exhausted retries -> GcRaceExhausted
    fs::write(&layout.manifest_file, fake_m.to_bounded_json_bytes().unwrap()).unwrap();
    assert!(matches!(
        unsafe { MmapCsrView::open_latest(&layout) },
        Err(GraphOpenError::GcRaceExhausted { .. })
    ));
}

#[cfg(feature = "lang-python")]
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
        unsafe { MmapCsrView::open_latest(&layout) }.unwrap().generation_id(),
        "gen-000002"
    );
}

#[cfg(all(unix, feature = "lang-python"))]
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
        ..ScanHooks::default()
    };
    let toctou_err = scan_python_worktree_with_hooks(&ws2, &hooks).unwrap_err();
    assert!(matches!(
        toctou_err,
        SnapshotScanError::ConcurrentMutation { .. }
    ));
}

#[cfg(feature = "lang-python")]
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

#[cfg(feature = "lang-python")]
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

#[cfg(feature = "lang-python")]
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

#[cfg(feature = "lang-python")]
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

#[cfg(feature = "lang-python")]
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
    let v_auth = unsafe { MmapCsrView::open_latest(&l_auth) }.unwrap();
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
        let rv = unsafe { MmapCsrView::open_latest(&rl) }.unwrap();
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
        unsafe { MmapCsrView::open_latest(&mp_layout) }.unwrap().generation_id(),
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
        assert!(unsafe { MmapCsrView::open_latest(&sym_layout) }.is_err());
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
        ..ScanHooks::default()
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
        ..ScanHooks::default()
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
        ..ScanHooks::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err_del, SnapshotScanError::ConcurrentMutation { .. }));
    }
}


#[cfg(feature = "lang-python")]
#[test]
fn s0_finalize_tmp_failure_is_precommit_typed_and_preserves_prior_generation() {
    let td = TempDir::new().unwrap();
    let ws = td.path().join("ws");
    let graphs = td.path().join("graphs");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("app.py"), "def before():
    return 1
").unwrap();
    let first = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(first.outcome, PublishOutcome::Published { generation_id: 1, .. }));
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let manifest_before = fs::read(&layout.manifest_file).unwrap();
    let gen1_before = fs::read(layout.snapshot_path(1)).unwrap();

    fs::write(ws.join("app.py"), "def after():
    return 2
").unwrap();
    let mut finalize_cb = |_file: &std::fs::File| -> Result<(), StorageError> {
        Err(StorageError::UnsupportedPlatform("injected finalize/sync failure".to_string()))
    };
    let mut hooks = PublishHooks {
        on_finalize_tmp_override: Some(&mut finalize_cb),
        ..Default::default()
    };
    let err = GraphPublisher::publish_worktree_with_hooks(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut hooks,
    )
    .unwrap_err();
    assert!(matches!(err, PublishError::Storage(StorageError::UnsupportedPlatform(_))));
    assert_eq!(fs::read(&layout.manifest_file).unwrap(), manifest_before);
    assert_eq!(fs::read(layout.snapshot_path(1)).unwrap(), gen1_before);
    assert!(!layout.snapshot_tmp_path(2).exists(), "failed finalize left temporary generation behind");
    assert!(!layout.snapshot_path(2).exists(), "incomplete generation became authoritative");
    assert_eq!(unsafe { MmapCsrView::open_latest(&layout) }.unwrap().generation_id(), "gen-000001");

    let second = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(second.outcome, PublishOutcome::Published { generation_id: 2, .. }));
}

#[cfg(feature = "lang-python")]
#[test]
fn p2a4_h1_dirsync_failed_skips_gc_and_retains_prior_gen() {
    use priornoesis_graph::publish::PublishStageHook;
    use std::sync::atomic::{AtomicBool, Ordering};

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("a.py"), "def f():\n    return 1\n").unwrap();

    let opts = PublishOptions {
        keep_recent_generations: 1,
        ..PublishOptions::default()
    };
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &opts).unwrap();
    assert!(matches!(r1.outcome, PublishOutcome::Published { generation_id: 1, .. }));

    // 1) Real GC retention check (no GC override) under DirSyncFailed
    fs::write(ws.join("a.py"), "def f():\n    return 2\n").unwrap();
    let mut stage_hooks = PublishHooks {
        on_stage: None,
        on_post_commit_dir_sync_override: Some(DurabilityStatus::DirSyncFailed {
            message: "simulated dir_sync failure".to_string(),
        }),
        on_post_lock_gc_override: None,
        on_finalize_tmp_override: None,
    };
    let r2 = GraphPublisher::publish_worktree_with_hooks(&ws, &graphs, &opts, &mut stage_hooks)
        .unwrap();
    assert!(matches!(r2.durability, DurabilityStatus::DirSyncFailed { .. }));
    assert!(
        layout.snapshots_dir.join("gen-000001.jev").exists(),
        "gen-1 must be retained when DirSyncFailed skips real GC"
    );
    assert!(layout.snapshots_dir.join("gen-000002.jev").exists());

    // 2) Separate callback non-invocation check (both BeforePostLockGc & on_post_lock_gc_override)
    fs::write(ws.join("a.py"), "def f():\n    return 3\n").unwrap();
    let pre_gc_hook_called = AtomicBool::new(false);
    let gc_override_called = AtomicBool::new(false);
    let mut stage_cb = |stage: PublishStageHook| {
        if stage == PublishStageHook::BeforePostLockGc {
            pre_gc_hook_called.store(true, Ordering::SeqCst);
        }
        Ok(())
    };
    let mut gc_cb = |_l: &GraphWorktreeLayout, _g: u64, _k: usize| {
        gc_override_called.store(true, Ordering::SeqCst);
        GcReport::default()
    };
    let mut cb_hooks = PublishHooks {
        on_stage: Some(&mut stage_cb),
        on_post_commit_dir_sync_override: Some(DurabilityStatus::DirSyncFailed {
            message: "simulated dir_sync failure 2".to_string(),
        }),
        on_post_lock_gc_override: Some(&mut gc_cb),
        on_finalize_tmp_override: None,
    };
    let r3 =
        GraphPublisher::publish_worktree_with_hooks(&ws, &graphs, &opts, &mut cb_hooks).unwrap();
    assert!(matches!(r3.durability, DurabilityStatus::DirSyncFailed { .. }));
    assert!(!pre_gc_hook_called.load(Ordering::SeqCst));
    assert!(!gc_override_called.load(Ordering::SeqCst));

    // 3) Separate confirmed publication GC-warning test
    fs::write(ws.join("a.py"), "def f():\n    return 4\n").unwrap();
    let mut warn_cb = |_l: &GraphWorktreeLayout, _g: u64, _k: usize| GcReport {
        warnings: vec!["confirmed_gc_warning".to_string()],
        ..Default::default()
    };
    let mut warn_hooks = PublishHooks {
        on_stage: None,
        on_post_commit_dir_sync_override: None,
        on_post_lock_gc_override: Some(&mut warn_cb),
        on_finalize_tmp_override: None,
    };
    let r4 = GraphPublisher::publish_worktree_with_hooks(&ws, &graphs, &opts, &mut warn_hooks)
        .unwrap();
    assert_eq!(r4.durability, DurabilityStatus::Confirmed);
    assert_eq!(r4.gc_report.warnings, vec!["confirmed_gc_warning".to_string()]);
}

#[cfg(feature = "lang-python")]
#[test]
fn p2a4_h2_reuse_reports_unconfirmed_reuse_and_skips_gc() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("a.py"), "x = 1\n").unwrap();

    let opts = PublishOptions {
        keep_recent_generations: 1,
        ..PublishOptions::default()
    };
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &opts).unwrap();
    assert_eq!(r1.durability, DurabilityStatus::Confirmed);

    // Add a synthetic older-style gen-1 retention check to verify reuse does not invoke GC
    fs::write(ws.join("a.py"), "x = 2\n").unwrap();
    let mut fail_hooks = PublishHooks {
        on_stage: None,
        on_post_commit_dir_sync_override: Some(DurabilityStatus::DirSyncFailed {
            message: "keep gen-1".to_string(),
        }),
        on_post_lock_gc_override: None,
        on_finalize_tmp_override: None,
    };
    let _r2 = GraphPublisher::publish_worktree_with_hooks(&ws, &graphs, &opts, &mut fail_hooks)
        .unwrap();
    assert!(layout.snapshots_dir.join("gen-000001.jev").exists());

    // Now reuse gen-2 without changing sources -> must report UnconfirmedReuse and skip GC
    let gc_called = AtomicBool::new(false);
    let mut gc_cb = |_l: &GraphWorktreeLayout, _g: u64, _k: usize| {
        gc_called.store(true, Ordering::SeqCst);
        GcReport::default()
    };
    let mut reuse_hooks = PublishHooks {
        on_stage: None,
        on_post_commit_dir_sync_override: None,
        on_post_lock_gc_override: Some(&mut gc_cb),
        on_finalize_tmp_override: None,
    };
    let r3 =
        GraphPublisher::publish_worktree_with_hooks(&ws, &graphs, &opts, &mut reuse_hooks).unwrap();
    assert!(matches!(
        r3.outcome,
        PublishOutcome::ReusedExisting { generation_id: 2, .. }
    ));
    assert!(matches!(
        r3.durability,
        DurabilityStatus::UnconfirmedReuse { .. }
    ));
    assert!(!gc_called.load(Ordering::SeqCst));
    assert!(layout.snapshots_dir.join("gen-000001.jev").exists());
}

#[cfg(unix)]
#[test]
fn p2a4_h3_scanner_rejects_symlink_parent_root_toctou_and_path_collisions() {
    use priornoesis_graph::scanner::scan_python_worktree;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicBool, Ordering};

    let tmp = TempDir::new().unwrap();
    let real_parent = tmp.path().join("real_parent");
    let real_ws = real_parent.join("ws");
    fs::create_dir_all(&real_ws).unwrap();
    fs::write(real_ws.join("a.py"), "x = 1\n").unwrap();

    // 1) Static symlinked parent
    let link_parent = tmp.path().join("link_parent");
    symlink(&real_parent, &link_parent).unwrap();
    assert!(scan_python_worktree(&link_parent.join("ws")).is_err());

    // 2) Static symlinked root
    let link_ws = tmp.path().join("link_ws");
    symlink(&real_ws, &link_ws).unwrap();
    assert!(scan_python_worktree(&link_ws).is_err());

    // 3) TOCTOU parent replacement via on_before_root_component
    let rparent = tmp.path().join("race_parent");
    let rws = rparent.join("ws");
    let outside = tmp.path().join("outside_parent");
    fs::create_dir_all(&rws).unwrap();
    fs::create_dir_all(outside.join("ws")).unwrap();
    fs::write(outside.join("ws/a.py"), "x = 1\n").unwrap();
    let swapped_parent = AtomicBool::new(false);
    let cb_parent = |comp: &str| {
        if comp.ends_with("/race_parent") && !swapped_parent.swap(true, Ordering::SeqCst) {
            let _ = fs::remove_dir_all(&rparent);
            let _ = symlink(&outside, &rparent);
        }
    };
    let err_parent = scan_python_worktree_with_hooks(
        &rws,
        &ScanHooks {
            on_before_root_component: Some(&cb_parent),
            ..ScanHooks::default()
        },
    )
    .unwrap_err();
    assert!(matches!(err_parent, SnapshotScanError::RootOpenFailed { .. }));

    // 4) TOCTOU root replacement via on_before_root_component
    let rroot_parent = tmp.path().join("race_root_parent");
    let rroot = rroot_parent.join("ws");
    fs::create_dir_all(&rroot).unwrap();
    fs::write(rroot.join("a.py"), "x = 1\n").unwrap();
    let swapped_root = AtomicBool::new(false);
    let cb_root = |comp: &str| {
        if comp.ends_with("/race_root_parent/ws") && !swapped_root.swap(true, Ordering::SeqCst) {
            let _ = fs::remove_dir_all(&rroot);
            let _ = symlink(&real_ws, &rroot);
        }
    };
    let err_root = scan_python_worktree_with_hooks(
        &rroot,
        &ScanHooks {
            on_before_root_component: Some(&cb_root),
            ..ScanHooks::default()
        },
    )
    .unwrap_err();
    assert!(matches!(err_root, SnapshotScanError::RootOpenFailed { .. }));

    // 5) Path normalization mismatch / collision (literal backslash + leading space)
    let norm_ws = tmp.path().join("norm_ws");
    fs::create_dir_all(norm_ws.join("a")).unwrap();
    fs::write(norm_ws.join("a/b.py"), "x = 1\n").unwrap();
    fs::write(norm_ws.join("a\\b.py"), "x = 2\n").unwrap();
    let err_norm = scan_python_worktree(&norm_ws).unwrap_err();
    assert!(matches!(
        err_norm,
        SnapshotScanError::PathNormalizationCollision { .. }
    ));

    let space_ws = tmp.path().join("space_ws");
    fs::create_dir_all(&space_ws).unwrap();
    fs::write(space_ws.join(" a.py"), "x = 1\n").unwrap();
    let err_space = scan_python_worktree(&space_ws).unwrap_err();
    assert!(matches!(
        err_space,
        SnapshotScanError::PathNormalizationCollision { .. }
    ));

    // 6) Valid control
    let ok = scan_python_worktree(&real_ws).unwrap();
    assert!(ok.sources.contains_key("a.py"));
}

#[cfg(all(unix, feature = "lang-python"))]
#[test]
fn p2a4_h4_owned_view_parity_permissions_and_bounded_reads() {
    use std::io::Cursor;
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("a.py"), "def foo():\n    return 1\n").unwrap();

    let res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let manifest = match res.outcome {
        PublishOutcome::Published { manifest, .. } => manifest,
        _ => unreachable!(),
    };

    // 1) OwnedCsrView parity with unsafe MmapCsrView
    let mmap_view = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
    let owned_view = OwnedCsrView::open_latest(&layout).unwrap();
    assert_eq!(owned_view.generation_id(), mmap_view.generation_id());
    assert_eq!(owned_view.node_count(), mmap_view.node_count());
    assert_eq!(owned_view.edge_count(), mmap_view.edge_count());

    // 2) Bounded read rejection: pre-allocation (metadata > max_bytes) and mid-stream (advertised_len = None)
    let err_pre = OwnedCsrView::open_for_manifest_with_max_bytes(&layout, &manifest, 256)
        .err()
        .expect("pre-allocation bound must fail");
    assert!(matches!(
        err_pre,
        GraphOpenError::Validation(SnapshotValidationError::InvalidFileSize { .. })
    ));

    let raw = fs::read(layout.snapshot_path(1)).unwrap();
    let err_stream = OwnedCsrView::from_reader_bounded(Cursor::new(raw), None, 256, None)
        .err()
        .expect("mid-stream bound must fail");
    assert!(matches!(
        err_stream,
        GraphOpenError::Validation(SnapshotValidationError::InvalidFileSize { .. })
    ));

    // 3) Reject 0o644 and 0o600 .jev snapshot permissions
    let snap_path = layout.snapshot_path(1);
    fs::set_permissions(&snap_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(OwnedCsrView::open_latest(&layout).is_err());
    assert!(unsafe { MmapCsrView::open_latest(&layout) }.is_err());

    fs::set_permissions(&snap_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(OwnedCsrView::open_latest(&layout).is_err());
    fs::set_permissions(&snap_path, fs::Permissions::from_mode(0o400)).unwrap();

    // 4) Reject 0o755 snapshots_dir and 0o644 manifest.json
    fs::set_permissions(&layout.snapshots_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(OwnedCsrView::open_latest(&layout).is_err());
    fs::set_permissions(&layout.snapshots_dir, fs::Permissions::from_mode(0o700)).unwrap();

    fs::set_permissions(&layout.manifest_file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(OwnedCsrView::open_latest(&layout).is_err());
    fs::set_permissions(&layout.manifest_file, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(OwnedCsrView::open_latest(&layout).is_ok());
}

#[cfg(feature = "lang-python")]
#[test]
fn p2a4_h5_module_node_and_posting_target_validation() {
    let mut sources = BTreeMap::new();
    sources.insert("a.py".to_string(), b"def alpha_fn():\n    return 1\n".to_vec());
    sources.insert("b.py".to_string(), b"def beta_fn():\n    return 2\n".to_vec());
    sources.insert("c.py".to_string(), b"def gamma_fn():\n    return 3\n".to_vec());
    let builder = PythonGraphBuilder::build_full_from_map(&sources).unwrap();
    let base_snap = compile_graph_ir_to_csr(
        builder.graph(),
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0x22u8; 16],
            built_at_unix: 1,
        },
    )
    .unwrap();

    // 1) .py with 0 module nodes -> InvalidModuleNode
    let mut s_no_mod = base_snap.clone();
    for n in &mut s_no_mod.nodes {
        n.is_file_node = false;
    }
    let b1 = reframe_with_valid_outer_checksums(s_no_mod);
    assert!(matches!(
        validate_framed_snapshot(&b1, None),
        Err(SnapshotValidationError::InvalidModuleNode { .. })
    ));

    // 2) Genuine .pyi (FileKind::PythonStub + "python") with 0 module nodes -> InvalidModuleNode
    let mut stub_sources = BTreeMap::new();
    stub_sources.insert("stub.pyi".to_string(), b"def stub_fn() -> int: ...\n".to_vec());
    let stub_builder = PythonGraphBuilder::build_full_from_map(&stub_sources).unwrap();
    let mut s_stub_no_mod = compile_graph_ir_to_csr(
        stub_builder.graph(),
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0x23u8; 16],
            built_at_unix: 1,
        },
    )
    .unwrap();
    for n in &mut s_stub_no_mod.nodes {
        n.is_file_node = false;
    }
    let b2 = reframe_with_valid_outer_checksums(s_stub_no_mod);
    assert!(matches!(
        validate_framed_snapshot(&b2, None),
        Err(SnapshotValidationError::InvalidModuleNode { .. })
    ));

    // 3) Spoofed module node (kind == "module" / label == "<module>" with is_file_node = false)
    let mut s_spoof = base_snap.clone();
    let lbl_off = s_spoof.string_arena.len() as u32;
    s_spoof.string_arena.extend_from_slice(b"<module>");
    if let Some(n) = s_spoof.nodes.iter_mut().find(|n| !n.is_file_node) {
        n.label_off = lbl_off;
        n.label_len = 8;
    }
    let b3 = reframe_with_valid_outer_checksums(s_spoof);
    assert!(matches!(
        validate_framed_snapshot(&b3, None),
        Err(SnapshotValidationError::InvalidModuleNode { .. })
    ));

    // 4) Wrong canonical module key (e.g. a.py::other#module marked is_file_node = true)
    let mut s_bad_ck = base_snap.clone();
    let bad_ck_off = s_bad_ck.string_arena.len() as u32;
    let bad_ck = b"a.py::other#module";
    s_bad_ck.string_arena.extend_from_slice(bad_ck);
    if let Some(n) = s_bad_ck.nodes.iter_mut().find(|n| n.is_file_node) {
        n.canonical_key_off = bad_ck_off;
        n.canonical_key_len = bad_ck.len() as u16;
    }
    let b4 = reframe_with_valid_outer_checksums(s_bad_ck);
    assert!(matches!(
        validate_framed_snapshot(&b4, None),
        Err(SnapshotValidationError::InvalidModuleNode { .. })
    ));

    // 5) Genuine non-Python validator fixture ("readme.txt", FileKind::Unknown, language="unknown",
    //    0 module nodes, 1 posting targeting fid=0) -> InvalidPostings
    let mut s_bad_post = base_snap.clone();
    let txt_path_off = s_bad_post.string_arena.len() as u32;
    let txt_path = b"readme.txt";
    s_bad_post.string_arena.extend_from_slice(txt_path);
    s_bad_post.files.truncate(1);
    s_bad_post.file_capabilities.truncate(1);
    s_bad_post.files[0].path_off = txt_path_off;
    s_bad_post.files[0].path_len = txt_path.len() as u16;
    s_bad_post.files[0].kind = 0; // FileKind::Unknown
    s_bad_post.file_capabilities[0].language = 0; // "unknown"
    s_bad_post.file_capabilities[0].call_graph = 0; // "unavailable"
    let ns0 = s_bad_post.files[0].node_range.0 as usize;
    let ne0 = s_bad_post.files[0].node_range.1 as usize;
    s_bad_post.nodes = s_bad_post.nodes[ns0..ne0].to_vec();
    s_bad_post.files[0].node_range = (0, s_bad_post.nodes.len() as u32);
    s_bad_post.out_offsets = vec![0; s_bad_post.nodes.len() + 1];
    s_bad_post.out_edges.clear();
    s_bad_post.in_offsets = vec![0; s_bad_post.nodes.len() + 1];
    s_bad_post.in_edges.clear();
    let term_off = s_bad_post.string_arena.len() as u32;
    s_bad_post.string_arena.extend_from_slice(b"zzz_post_term");
    s_bad_post.terms = vec![(term_off, 13)];
    s_bad_post.term_idf_q16 = vec![65536];
    s_bad_post.posting_offsets = vec![0, 1];
    s_bad_post.posting_file_ids = vec![0];
    s_bad_post.posting_scores_q16 = vec![100];
    let fn_ck_off = s_bad_post.string_arena.len() as u32;
    let fn_ck = b"readme.txt::aa_not_mod#function";
    s_bad_post.string_arena.extend_from_slice(fn_ck);
    let fn_lbl_off = s_bad_post.string_arena.len() as u32;
    let fn_lbl = b"aa_not_mod";
    s_bad_post.string_arena.extend_from_slice(fn_lbl);
    let mut prev_ok_ck_off = fn_ck_off;
    for (idx, n) in s_bad_post.nodes.iter_mut().enumerate() {
        n.is_file_node = false;
        if idx == 0 {
            n.canonical_key_off = fn_ck_off;
            n.canonical_key_len = fn_ck.len() as u16;
            n.label_off = fn_lbl_off;
            n.label_len = fn_lbl.len() as u16;
            prev_ok_ck_off = fn_ck_off;
        } else {
            let ck_s = format!("readme.txt::zz_sym_{idx}#function");
            let off = s_bad_post.string_arena.len() as u32;
            s_bad_post.string_arena.extend_from_slice(ck_s.as_bytes());
            n.canonical_key_off = off;
            n.canonical_key_len = ck_s.len() as u16;
            let _ = prev_ok_ck_off;
        }
    }
    let b5 = reframe_with_valid_outer_checksums(s_bad_post);
    let err5 = validate_framed_snapshot(&b5, None).err();
    assert!(
        matches!(err5, Some(SnapshotValidationError::InvalidPostings(_))),
        "expected InvalidPostings, got {err5:?}"
    );

    // 6) Valid .py + .pyi control where search_terms returns exact module node IDs
    let mut ctrl_sources = BTreeMap::new();
    ctrl_sources.insert("a.py".to_string(), b"def alpha_fn():\n    return 1\n".to_vec());
    ctrl_sources.insert("b.pyi".to_string(), b"def beta_stub() -> int: ...\n".to_vec());
    let ctrl_builder = PythonGraphBuilder::build_full_from_map(&ctrl_sources).unwrap();
    let mut ctrl_snap = compile_graph_ir_to_csr(
        ctrl_builder.graph(),
        CsrHeaderMetadata {
            generation_id: 2,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0x33u8; 16],
            built_at_unix: 2,
        },
    )
    .unwrap();
    let off_alpha = ctrl_snap.string_arena.len() as u32;
    ctrl_snap.string_arena.extend_from_slice(b"alpha");
    ctrl_snap.terms = vec![(off_alpha, 5)];
    ctrl_snap.term_idf_q16 = vec![65536];
    ctrl_snap.posting_offsets = vec![0, 1];
    ctrl_snap.posting_file_ids = vec![0];
    ctrl_snap.posting_scores_q16 = vec![4095];
    let ctrl_bytes = reframe_with_valid_outer_checksums(ctrl_snap);
    let ctrl_view = OwnedCsrView::from_bytes(&ctrl_bytes).unwrap();
    let hits = ctrl_view.search_terms(&["alpha".to_string()], 5);
    assert_eq!(hits.len(), 1);
    let mod_a = ctrl_view.lookup_symbol("a.py::<module>#module").unwrap();
    assert_eq!(hits[0].node_id, mod_a.id);
}

#[cfg(all(unix, feature = "lang-python"))]
#[test]
fn p2a4_h6_generation_id_overflow_preserves_manifest_and_snapshot() {
    use priornoesis_graph::csr::JEVIDX_FORMAT_VERSION;
    use priornoesis_graph::{CURRENT_ABI_FLAGS, CURRENT_BUILDER_SEMANTICS_VER};
    use priornoesis_storage::GraphManifest;
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("a.py"), "x = 1\n").unwrap();

    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    layout.ensure_dirs().unwrap();

    let snap_bytes = b"pre-seeded-max-gen-snapshot-bytes";
    let snap_path = layout.snapshot_path(u64::MAX);
    fs::write(&snap_path, snap_bytes).unwrap();
    fs::set_permissions(&snap_path, fs::Permissions::from_mode(0o400)).unwrap();

    let manifest = GraphManifest {
        schema_version: 1,
        generation_id: u64::MAX,
        snapshot_file: format!("snapshots/gen-{}.jev", u64::MAX),
        format_version: JEVIDX_FORMAT_VERSION,
        abi_flags: CURRENT_ABI_FLAGS,
        builder_semantics_ver: CURRENT_BUILDER_SEMANTICS_VER,
        payload_blake3: "00".repeat(32),
        git_oid_len: 0,
        git_head_oid_hex: String::new(),
        dirty_sig_hex: "00".repeat(16),
        built_at_unix: 1,
        file_count: 1,
        node_count: 1,
        edge_count: 0,
        ast_coverage_bps: 10000,
    };
    let manifest_bytes = manifest.to_bounded_json_bytes().unwrap();
    fs::write(&layout.manifest_file, &manifest_bytes).unwrap();
    fs::set_permissions(&layout.manifest_file, fs::Permissions::from_mode(0o600)).unwrap();

    let err = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default())
        .expect_err("u64::MAX must fail with GenerationIdOverflow");
    assert!(matches!(err, PublishError::GenerationIdOverflow));

    assert_eq!(fs::read(&layout.manifest_file).unwrap(), manifest_bytes);
    assert_eq!(fs::read(&snap_path).unwrap(), snap_bytes);
}

#[cfg(all(unix, feature = "lang-python"))]
#[test]
fn p2a4_h4_r1_symlinked_cache_ancestor_rejected() {
    use priornoesis_storage::{ensure_strict_private_dir, StorageError};
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let real_parent = tmp.path().join("real_parent");
    let real_graphs = real_parent.join("graphs");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("a.py"), "x = 1\n").unwrap();

    // Valid control
    GraphPublisher::publish_worktree(&ws, &real_graphs, &PublishOptions::default()).unwrap();
    let real_layout = GraphPublisher::layout_for_worktree(&ws, &real_graphs).unwrap();
    assert!(OwnedCsrView::open_latest(&real_layout).is_ok());

    // 1) Symlinked graphs_dir
    let link_graphs = tmp.path().join("link_graphs");
    symlink(&real_graphs, &link_graphs).unwrap();
    let link_layout = GraphPublisher::layout_for_worktree(&ws, &link_graphs).unwrap();
    assert!(matches!(
        OwnedCsrView::open_latest(&link_layout),
        Err(GraphOpenError::Storage(StorageError::UnsafePath(_)))
    ));
    assert!(matches!(
        unsafe { MmapCsrView::open_latest(&link_layout) },
        Err(GraphOpenError::Storage(StorageError::UnsafePath(_)))
    ));
    assert!(matches!(
        ensure_strict_private_dir(&link_graphs.join("nested")),
        Err(StorageError::UnsafePath(_))
    ));
    assert!(matches!(
        GraphPublisher::publish_worktree(&ws, &link_graphs, &PublishOptions::default()),
        Err(PublishError::Storage(StorageError::UnsafePath(_)))
    ));

    // 2) Symlinked parent-of-graphs_dir
    let link_parent = tmp.path().join("link_parent");
    symlink(&real_parent, &link_parent).unwrap();
    let parent_link_graphs = link_parent.join("graphs");
    let parent_link_layout = GraphPublisher::layout_for_worktree(&ws, &parent_link_graphs).unwrap();
    assert!(matches!(
        OwnedCsrView::open_latest(&parent_link_layout),
        Err(GraphOpenError::Storage(StorageError::UnsafePath(_)))
    ));
    assert!(matches!(
        ensure_strict_private_dir(&parent_link_graphs.join("nested")),
        Err(StorageError::UnsafePath(_))
    ));
}

#[cfg(feature = "lang-python")]
#[test]
fn p2a4_h5_r1_path_kind_capability_consistency_and_empty_postings() {
    let mut py_sources = BTreeMap::new();
    py_sources.insert("a.py".to_string(), b"def foo():\n    return 1\n".to_vec());
    let py_builder = PythonGraphBuilder::build_full_from_map(&py_sources).unwrap();
    let mut base_py = compile_graph_ir_to_csr(
        py_builder.graph(),
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0x55u8; 16],
            built_at_unix: 1,
        },
    )
    .unwrap();
    base_py.terms.clear();
    base_py.term_idf_q16.clear();
    base_py.posting_offsets = vec![0];
    base_py.posting_file_ids.clear();
    base_py.posting_scores_q16.clear();

    // 1) "a.py" + FileKind::Unknown (0) + language="python" (1) + 0 module nodes + empty postings
    let mut c1 = base_py.clone();
    c1.files[0].kind = 0;
    let fn_ck_off = c1.string_arena.len() as u32;
    let fn_ck = b"a.py::aa_fn#function";
    c1.string_arena.extend_from_slice(fn_ck);
    let fn_lbl_off = c1.string_arena.len() as u32;
    let fn_lbl = b"aa_fn";
    c1.string_arena.extend_from_slice(fn_lbl);
    for n in &mut c1.nodes {
        if n.is_file_node {
            n.is_file_node = false;
            n.canonical_key_off = fn_ck_off;
            n.canonical_key_len = fn_ck.len() as u16;
            n.label_off = fn_lbl_off;
            n.label_len = fn_lbl.len() as u16;
        }
    }
    let b1 = reframe_with_valid_outer_checksums(c1);
    assert!(matches!(
        validate_framed_snapshot(&b1, None),
        Err(SnapshotValidationError::FileKindCapabilityMismatch { .. })
    ));

    // 2) "a.py" + FileKind::Python (1) + language="unknown" (0) + empty postings
    let mut c2 = base_py.clone();
    c2.file_capabilities[0].language = 0;
    let b2 = reframe_with_valid_outer_checksums(c2);
    assert!(matches!(
        validate_framed_snapshot(&b2, None),
        Err(SnapshotValidationError::FileKindCapabilityMismatch { .. })
    ));

    // 3) "a.py" + FileKind::PythonStub (2) + language="python" (1) + empty postings
    let mut c3 = base_py.clone();
    c3.files[0].kind = 2;
    let b3 = reframe_with_valid_outer_checksums(c3);
    assert!(matches!(
        validate_framed_snapshot(&b3, None),
        Err(SnapshotValidationError::FileKindCapabilityMismatch { .. })
    ));

    // 4) "readme.txt" + FileKind::Unknown (0) + language="python" (1) + empty postings
    let mut c4 = base_py.clone();
    let txt_off = c4.string_arena.len() as u32;
    let txt = b"readme.txt";
    c4.string_arena.extend_from_slice(txt);
    c4.files[0].path_off = txt_off;
    c4.files[0].path_len = txt.len() as u16;
    c4.files[0].kind = 0;
    c4.file_capabilities[0].language = 1;
    let b4 = reframe_with_valid_outer_checksums(c4);
    assert!(matches!(
        validate_framed_snapshot(&b4, None),
        Err(SnapshotValidationError::FileKindCapabilityMismatch { .. })
    ));

    // 5) Positive controls: genuine .py and genuine .pyi pass
    let b_ok_py = reframe_with_valid_outer_checksums(base_py);
    assert!(validate_framed_snapshot(&b_ok_py, None).is_ok());

    let mut stub_sources = BTreeMap::new();
    stub_sources.insert("stub.pyi".to_string(), b"def stub_fn() -> int: ...\n".to_vec());
    let stub_builder = PythonGraphBuilder::build_full_from_map(&stub_sources).unwrap();
    let stub_snap = compile_graph_ir_to_csr(
        stub_builder.graph(),
        CsrHeaderMetadata {
            generation_id: 2,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0x66u8; 16],
            built_at_unix: 2,
        },
    )
    .unwrap();
    let (b_ok_stub, _) = serialize_framed_snapshot(&stub_snap).unwrap();
    assert!(validate_framed_snapshot(&b_ok_stub, None).is_ok());
}
