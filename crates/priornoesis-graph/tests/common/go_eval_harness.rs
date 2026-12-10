#![allow(dead_code)]
//! Test-only neutral Go evaluation exporter and complete normalized CSR comparator.
//! Exposes existing public `jev-graph` structures without reading ground truth,
//! embedding acceptance thresholds, or coupling to any specific corpus.

use priornoesis_graph::csr::{
    validate_framed_snapshot, ArchivedCsrGraphSnapshot, FileKind, OwnedCsrView,
};
use priornoesis_graph::go_ir::GoGraphBuilder;
use priornoesis_graph::go_lang::extract_go_file;
use priornoesis_graph::ir::{
    GraphIr, IncrementalUpdateReport, NodeIdentityKind, UnresolvedRefReason,
};
use priornoesis_graph::leiden::{
    decide_or_recompute_communities, detect_communities, project_graph_ir,
    verify_connected_communities, CommunityAssignment, CommunityDecision, CommunityPolicy,
};
use priornoesis_graph::mmap_view::MmapCsrView;
use priornoesis_graph::publish::{PublishOutcome, PublishResult};
use priornoesis_graph::scanner::{scan_workspace_worktree_with_options, ScanHooks, ScanOptions};
use priornoesis_graph::unified::UnifiedSymbolResolver;
use priornoesis_graph::{GraphIndexView, LeidenConfig, RelationKind, WorkspaceGraphBuilder};
use priornoesis_symbol::{AnchorResolver, AnchorVerifyInput};
use priornoesis_storage::{GraphManifest, GraphWorktreeLayout};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

pub struct NeutralExportSummary {
    pub execution_id: String,
    pub files_written: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionIdentity {
    pub execution_id: String,
    pub observation_mode: String,
    pub graph_origin: String,
    pub source_inventory_digest_blake3: Option<String>,
    pub dirty_sig_hex: Option<String>,
    pub enabled_langs_mask: u32,
    pub cache_policy: String,
    pub community_policy: String,
    pub mutation_sequence: Vec<String>,
    pub reference_for_execution_id: Option<String>,
}

#[derive(Debug, Clone)]
pub enum InitOrderEvidence {
    /// Exact `(decl_start_byte, decl_end_byte)` keyed by canonical_key from the same execution's Go sources.
    SourceByteOffsets(BTreeMap<String, (usize, usize)>),
    /// Only when caller verifies `GraphIr` was produced by `go_lang::extract_go_file` + `assign_sig_hashes`,
    /// where `#<hash>_<ord>` encodes 1-based lexical AST walk order.
    VerifiedLexicalSigHashOrdinals,
    /// Neither byte offsets nor verified ordinal metadata is available.
    Unavailable,
}

fn norm_rel(p: &str) -> String {
    let s = p.trim().replace('\\', "/");
    s.strip_prefix("./").unwrap_or(&s).to_string()
}

pub fn lang_for_rel_path(rel_path: &str) -> &'static str {
    if rel_path.ends_with(".go") {
        "go"
    } else if rel_path.ends_with(".py") || rel_path.ends_with(".pyi") {
        "python"
    } else if rel_path.ends_with(".ts")
        || rel_path.ends_with(".tsx")
        || rel_path.ends_with(".mts")
        || rel_path.ends_with(".cts")
        || rel_path.ends_with(".d.ts")
        || rel_path.ends_with(".d.mts")
        || rel_path.ends_with(".d.cts")
    {
        "typescript"
    } else if rel_path.ends_with(".js")
        || rel_path.ends_with(".jsx")
        || rel_path.ends_with(".mjs")
        || rel_path.ends_with(".cjs")
    {
        "javascript"
    } else if rel_path.ends_with(".rs") {
        "rust"
    } else {
        "unknown"
    }
}

pub fn unresolved_reason_family(reason: &UnresolvedRefReason) -> &'static str {
    match reason {
        UnresolvedRefReason::ExternalOrMissingModule => "external_or_missing_module",
        UnresolvedRefReason::SymbolNotFoundInModule => "symbol_not_found_in_module",
        UnresolvedRefReason::UnboundName => "unbound_name",
        UnresolvedRefReason::DynamicReceiver => "dynamic_receiver",
        UnresolvedRefReason::DynamicCallee => "dynamic_callee",
        UnresolvedRefReason::AmbiguousTarget { .. } => "ambiguous_target",
        UnresolvedRefReason::SnapshotOrdinalOnlyTarget { .. } => "snapshot_ordinal_only_target",
        UnresolvedRefReason::ParseErrorInSite => "parse_error_in_site",
        UnresolvedRefReason::WildcardSourceUnavailable => "wildcard_source_unavailable",
        UnresolvedRefReason::ReExportCycle => "re_export_cycle",
        UnresolvedRefReason::DynamicImportOrRequire => "dynamic_import_or_require",
        UnresolvedRefReason::UnsupportedBuildConfig { .. } => "unsupported_build_config",
        UnresolvedRefReason::MacroOrCfgUnsupported => "macro_or_cfg_unsupported",
        UnresolvedRefReason::UnrepresentableSymbolName => "unrepresentable_symbol_name",
    }
}

pub fn compute_source_inventory_digest(
    sources: &BTreeMap<String, Vec<u8>>,
    manifests: &BTreeMap<String, Vec<u8>>,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"jev-source-inventory-v1\0");
    for (rel, bytes) in sources {
        h.update(b"S\0");
        h.update(norm_rel(rel).as_bytes());
        h.update(b"\0");
        h.update(blake3::hash(bytes).as_bytes());
    }
    for (rel, bytes) in manifests {
        h.update(b"M\0");
        h.update(norm_rel(rel).as_bytes());
        h.update(b"\0");
        h.update(blake3::hash(bytes).as_bytes());
    }
    hex::encode(h.finalize().as_bytes())
}

#[allow(clippy::too_many_arguments)]
pub fn build_execution_identity(
    observation_mode: &str,
    graph_origin: &str,
    source_inventory_digest_blake3: Option<String>,
    dirty_sig_hex: Option<String>,
    enabled_langs_mask: u32,
    cache_policy: &str,
    community_policy: &str,
    mutation_sequence: Vec<String>,
    reference_for_execution_id: Option<String>,
    run_tag: Option<&str>,
) -> ExecutionIdentity {
    let mut h = blake3::Hasher::new();
    h.update(b"jev-exec-id-v1\0");
    h.update(observation_mode.as_bytes());
    h.update(b"\0");
    h.update(graph_origin.as_bytes());
    h.update(b"\0");
    h.update(source_inventory_digest_blake3.as_deref().unwrap_or("").as_bytes());
    h.update(b"\0");
    h.update(dirty_sig_hex.as_deref().unwrap_or("").as_bytes());
    h.update(b"\0");
    h.update(&enabled_langs_mask.to_le_bytes());
    h.update(cache_policy.as_bytes());
    h.update(b"\0");
    h.update(community_policy.as_bytes());
    h.update(b"\0");
    for m in &mutation_sequence {
        h.update(m.as_bytes());
        h.update(b"\0");
    }
    h.update(reference_for_execution_id.as_deref().unwrap_or("").as_bytes());
    h.update(b"\0");
    h.update(run_tag.unwrap_or("").as_bytes());
    let execution_id = hex::encode(&h.finalize().as_bytes()[..16]);
    ExecutionIdentity {
        execution_id,
        observation_mode: observation_mode.to_string(),
        graph_origin: graph_origin.to_string(),
        source_inventory_digest_blake3,
        dirty_sig_hex,
        enabled_langs_mask,
        cache_policy: cache_policy.to_string(),
        community_policy: community_policy.to_string(),
        mutation_sequence,
        reference_for_execution_id,
    }
}

fn collect_go_init_byte_offsets(sources: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, (usize, usize)> {
    let mut out = BTreeMap::new();
    for (rel, bytes) in sources {
        if rel.ends_with(".go") {
            let ext = extract_go_file(rel, bytes);
            for s in &ext.symbols {
                if s.container.is_none() && s.kind == "function" && s.name == "init" {
                    out.insert(
                        s.key.to_canonical_string(),
                        (s.decl_start_byte, s.decl_end_byte),
                    );
                }
            }
        }
    }
    out
}

fn parse_verified_sig_hash_ordinal(canonical_key: &str) -> Option<u64> {
    let seg = canonical_key.split('#').nth(2)?;
    let (_, ord_str) = seg.rsplit_once('_')?;
    ord_str.parse::<u64>().ok()
}

pub fn project_track2_candidate(
    ir: &GraphIr,
    ca: Option<&CommunityAssignment>,
    include_modules: bool,
    init_order: &InitOrderEvidence,
) -> Value {
    let mut init_ordinals: BTreeMap<String, usize> = BTreeMap::new();
    let mut init_unavailable: BTreeSet<String> = BTreeSet::new();
    let mut init_by_file: BTreeMap<&str, Vec<(u64, u64, &str)>> = BTreeMap::new();

    for (ck, n) in &ir.nodes {
        if n.identity_kind == NodeIdentityKind::Symbol
            && lang_for_rel_path(&n.file_path) == "go"
            && n.kind == "function"
            && n.container.is_none()
            && n.name == "init"
        {
            match init_order {
                InitOrderEvidence::SourceByteOffsets(offsets) => {
                    if let Some(&(sb, eb)) = offsets.get(ck) {
                        init_by_file
                            .entry(n.file_path.as_str())
                            .or_default()
                            .push((sb as u64, eb as u64, ck.as_str()));
                    } else {
                        init_unavailable.insert(ck.clone());
                    }
                }
                InitOrderEvidence::VerifiedLexicalSigHashOrdinals => {
                    if let Some(ord) = parse_verified_sig_hash_ordinal(ck) {
                        init_by_file
                            .entry(n.file_path.as_str())
                            .or_default()
                            .push((n.start_line as u64, ord, ck.as_str()));
                    } else {
                        init_unavailable.insert(ck.clone());
                    }
                }
                InitOrderEvidence::Unavailable => {
                    init_unavailable.insert(ck.clone());
                }
            }
        }
    }
    for items in init_by_file.values_mut() {
        items.sort_by_key(|&(a, b, _)| (a, b));
        for (idx, (_, _, ck)) in items.iter().enumerate() {
            init_ordinals.insert((*ck).to_string(), idx + 1);
        }
    }

    let mut nodes = Vec::new();
    for (ck, n) in &ir.nodes {
        let is_mod = n.identity_kind == NodeIdentityKind::Module;
        if is_mod && !include_modules {
            continue;
        }
        let lang = lang_for_rel_path(&n.file_path);
        let is_go_init = !is_mod
            && lang == "go"
            && n.kind == "function"
            && n.container.is_none()
            && n.name == "init";
        let (label_val, sig_hash_val, init_avail) = if is_mod {
            (json!("<module>"), Value::Null, Value::Null)
        } else if is_go_init {
            if let Some(&ord) = init_ordinals.get(ck) {
                (json!(format!("init@{ord}")), Value::Null, json!("available"))
            } else {
                (
                    Value::Null,
                    Value::Null,
                    json!("unavailable_missing_lexical_order"),
                )
            }
        } else if lang == "rust" {
            (
                json!(n.qualified_name.replace('.', "::")),
                ck.split('#').nth(2).map(|s| json!(s)).unwrap_or(Value::Null),
                Value::Null,
            )
        } else {
            (
                json!(n.qualified_name),
                ck.split('#').nth(2).map(|s| json!(s)).unwrap_or(Value::Null),
                Value::Null,
            )
        };
        let community = ca.and_then(|c| c.node_communities.get(ck).copied());
        let mut obj = json!({
            "id": ck,
            "canonical_key": ck,
            "sig_hash": sig_hash_val,
            "source_file": norm_rel(&n.file_path),
            "start_line": n.start_line,
            "label": label_val,
            "language": lang,
            "is_module": is_mod,
            "community": community
        });
        if !init_avail.is_null() {
            obj["init_label_projection_availability"] = init_avail;
        }
        nodes.push(obj);
    }

    let mut seen_ref_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    let mut links = Vec::new();
    for e in &ir.edges {
        let Some(sn) = ir.nodes.get(&e.src) else {
            continue;
        };
        let Some(tn) = ir.nodes.get(&e.dst) else {
            continue;
        };
        if !include_modules
            && (sn.identity_kind == NodeIdentityKind::Module
                || tn.identity_kind == NodeIdentityKind::Module)
        {
            continue;
        }
        if e.relation == RelationKind::References
            && !seen_ref_pairs.insert((e.src.clone(), e.dst.clone()))
        {
            continue;
        }
        let rel = match e.relation {
            RelationKind::Calls => "calls",
            RelationKind::ImportsFrom => "imports_from",
            RelationKind::Inherits => "inherits",
            RelationKind::References => "references",
            RelationKind::IndirectCall => "indirect_call",
            RelationKind::RationaleFor => "rationale_for",
        };
        links.push(json!({
            "source": e.src,
            "target": e.dst,
            "relation": rel,
            "site_line": e.provenance.site_line,
            "cross_file": norm_rel(&sn.file_path) != norm_rel(&tn.file_path),
            "language": lang_for_rel_path(&sn.file_path)
        }));
    }

    let unresolved_references: Vec<Value> = ir
        .unresolved_references
        .iter()
        .map(|u| {
            json!({
                "file": norm_rel(&u.file),
                "enclosing_symbol": u.enclosing_symbol,
                "line": u.line,
                "kind": serde_json::to_value(u.kind).unwrap_or(json!("unknown")),
                "raw_target": u.raw_target,
                "reason": unresolved_reason_family(&u.reason),
            })
        })
        .collect();

    let init_projection_status = if init_unavailable.is_empty() {
        "available"
    } else {
        "partial_or_unavailable_missing_lexical_order"
    };

    json!({
        "init_projection_availability": init_projection_status,
        "nodes": nodes,
        "links": links,
        "unresolved_references": unresolved_references
    })
}

pub fn build_semantic_sidecar(ir: &GraphIr) -> Value {
    let symbols: Vec<Value> = ir
        .nodes
        .values()
        .filter(|n| n.identity_kind == NodeIdentityKind::Symbol)
        .map(|n| {
            json!({
                "canonical_key": n.canonical_key,
                "file": norm_rel(&n.file_path),
                "module_name": n.module_name,
                "container": n.container,
                "name": n.name,
                "qualified_name": n.qualified_name,
                "kind": n.kind,
                "language": lang_for_rel_path(&n.file_path),
                "identity_stability": serde_json::to_value(n.identity_stability).unwrap(),
                "start_line": n.start_line,
                "end_line": n.end_line,
                "ast_v2_fp": n.ast_v2_fp,
                "resolution_fp": n.resolution_fp,
                "has_parse_error": n.has_parse_error,
            })
        })
        .collect();

    let edges: Vec<Value> = ir
        .edges
        .iter()
        .map(|e| {
            let rel = match e.relation {
                RelationKind::Calls => "calls",
                RelationKind::ImportsFrom => "imports_from",
                RelationKind::Inherits => "inherits",
                RelationKind::References => "references",
                RelationKind::IndirectCall => "indirect_call",
                RelationKind::RationaleFor => "rationale_for",
            };
            json!({
                "src": e.src,
                "dst": e.dst,
                "relation": rel,
                "confidence": serde_json::to_value(e.confidence).unwrap(),
                "provenance_kind": serde_json::to_value(e.provenance.kind).unwrap(),
                "site_file": norm_rel(&e.provenance.site_file),
                "site_line": e.provenance.site_line,
                "evidence": e.provenance.evidence,
            })
        })
        .collect();

    let unresolved: Vec<Value> = ir
        .unresolved_references
        .iter()
        .map(|u| {
            let (candidates, detail) = match &u.reason {
                UnresolvedRefReason::AmbiguousTarget { candidates }
                | UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } => {
                    (Some(candidates.clone()), None)
                }
                UnresolvedRefReason::UnsupportedBuildConfig { detail } => {
                    (None, Some(detail.clone()))
                }
                _ => (None, None),
            };
            json!({
                "file": norm_rel(&u.file),
                "enclosing_symbol": u.enclosing_symbol,
                "line": u.line,
                "kind": serde_json::to_value(u.kind).unwrap(),
                "raw_target": u.raw_target,
                "reason_family": unresolved_reason_family(&u.reason),
                "reason_raw": serde_json::to_value(&u.reason).unwrap(),
                "candidates": candidates,
                "detail": detail,
            })
        })
        .collect();

    let file_capabilities: Vec<Value> = ir
        .files
        .iter()
        .map(|(f, s)| {
            json!({
                "file": norm_rel(f),
                "module_name": s.module_name,
                "language": s.capability.language,
                "analysis_tier": s.capability.analysis_tier,
                "parse_status": s.capability.parse_status,
                "symbol_resolution": s.capability.symbol_resolution,
                "call_graph": s.capability.call_graph,
                "unresolved_references": s.capability.unresolved_references,
                "resolution_completeness": serde_json::to_value(s.resolution_completeness).unwrap(),
                "parse_error_count": s.parse_error_count,
                "has_wildcard_import": s.has_wildcard_import,
                "body_fp": s.body_fp,
                "resolution_fp": s.resolution_fp,
            })
        })
        .collect();

    json!({
        "schema_version": 2,
        "availability": "available",
        "symbols": symbols,
        "edges": edges,
        "unresolved": unresolved,
        "file_capabilities": file_capabilities,
    })
}

fn build_go_extractions_json(sources: &BTreeMap<String, Vec<u8>>, origin_label: &str) -> Value {
    let mut go_extractions = Vec::new();
    for (rel, bytes) in sources {
        if rel.ends_with(".go") {
            let ext = extract_go_file(rel, bytes);
            go_extractions.push(json!({
                "rel_path": ext.rel_path,
                "package_name": ext.package_name,
                "module_name": ext.module_name,
                "build_meta": ext.build_meta,
                "parse_status": ext.parse_status,
                "parse_error_count": ext.parse_error_count,
                "imports": ext.imports,
                "symbols": ext.symbols.iter().map(|s| json!({
                    "canonical_key": s.key.to_canonical_string(),
                    "name": s.name,
                    "container": s.container,
                    "qualified_name": s.qualified_name,
                    "kind": s.kind,
                    "start_line": s.start_line,
                    "end_line": s.end_line,
                    "header_start_byte": s.header_start_byte,
                    "decl_start_byte": s.decl_start_byte,
                    "decl_end_byte": s.decl_end_byte,
                    "name_start_byte": s.name_start_byte,
                    "name_end_byte": s.name_end_byte,
                    "identity_stability": s.identity_stability,
                    "has_parse_error": s.has_parse_error,
                    "fingerprint": s.fingerprint.as_ref().map(|f| f.as_storage_string()),
                    "exported": s.exported,
                    "receiver_base_type": s.receiver_base_type,
                    "receiver_is_pointer": s.receiver_is_pointer,
                    "return_type": s.return_type,
                    "has_build_constraint": s.has_build_constraint,
                })).collect::<Vec<_>>(),
                "capability": ext.capability,
            }));
        }
    }
    json!({
        "schema_version": 2,
        "availability": "available",
        "extraction_origin": origin_label,
        "go_files": go_extractions,
    })
}

#[allow(clippy::too_many_arguments)]
fn write_six_artifacts(
    out_dir: &Path,
    exec_id: &ExecutionIdentity,
    mut raw_ir_json: Value,
    mut track2_json: Value,
    mut extraction_json: Value,
    mut communities_json: Value,
    mut sidecar_json: Value,
    mut telemetry_json: Value,
) -> NeutralExportSummary {
    fs::create_dir_all(out_dir).expect("create neutral export out_dir");
    let id_val = serde_json::to_value(exec_id).unwrap();
    for doc in [
        &mut raw_ir_json,
        &mut track2_json,
        &mut extraction_json,
        &mut communities_json,
        &mut sidecar_json,
        &mut telemetry_json,
    ] {
        if let Some(obj) = doc.as_object_mut() {
            obj.insert("execution_identity".to_string(), id_val.clone());
        }
    }
    let files = [
        ("raw_graph_ir.json", raw_ir_json),
        ("track2_candidate.json", track2_json),
        ("extraction_metadata.json", extraction_json),
        ("communities.json", communities_json),
        ("semantic_sidecar.json", sidecar_json),
        ("incremental_and_cache_telemetry.json", telemetry_json),
    ];
    let mut written = Vec::new();
    for (fname, val) in files {
        fs::write(out_dir.join(fname), serde_json::to_vec_pretty(&val).unwrap()).unwrap();
        written.push(fname.to_string());
    }
    NeutralExportSummary {
        execution_id: exec_id.execution_id.clone(),
        files_written: written,
    }
}

#[allow(clippy::too_many_arguments)]
fn export_from_in_memory_ir(
    out_dir: &Path,
    exec_id: ExecutionIdentity,
    ir: &GraphIr,
    ca: &CommunityAssignment,
    connected: bool,
    comm_recomputed: Option<bool>,
    comm_edge_delta: Option<u64>,
    comm_baseline_edges: Option<u64>,
    sources_opt: Option<(&BTreeMap<String, Vec<u8>>, &str)>,
    telemetry_json: Value,
) -> NeutralExportSummary {
    let init_order = match sources_opt {
        Some((srcs, _)) => InitOrderEvidence::SourceByteOffsets(collect_go_init_byte_offsets(srcs)),
        None => InitOrderEvidence::VerifiedLexicalSigHashOrdinals,
    };
    let raw_ir_json = json!({
        "schema_version": 2,
        "availability": "available",
        "graph_ir": ir,
    });
    let track2_json = project_track2_candidate(ir, Some(ca), true, &init_order);
    let extraction_json = match sources_opt {
        Some((srcs, origin)) => build_go_extractions_json(srcs, origin),
        None => json!({
            "schema_version": 2,
            "availability": "unavailable_sources_not_provided",
            "extraction_origin": "unavailable",
        }),
    };
    let communities_json = json!({
        "schema_version": 2,
        "availability": "available",
        "community_policy": exec_id.community_policy,
        "community_count": ca.community_count,
        "community_names": ca.community_names,
        "node_communities": ca.node_communities,
        "file_communities": ca.file_communities,
        "connected_communities_verified": connected,
        "recomputed": comm_recomputed,
        "edge_delta": comm_edge_delta,
        "baseline_edges": comm_baseline_edges,
    });
    let sidecar_json = build_semantic_sidecar(ir);
    write_six_artifacts(
        out_dir,
        &exec_id,
        raw_ir_json,
        track2_json,
        extraction_json,
        communities_json,
        sidecar_json,
        telemetry_json,
    )
}

/// Mode 1: Static full-build export (single scan -> WorkspaceGraphBuilder -> detect_communities).
pub fn export_static_full_build(
    workspace_dir: &Path,
    out_dir: &Path,
    scan_opts: ScanOptions,
    run_tag: Option<&str>,
) -> NeutralExportSummary {
    let snap = scan_workspace_worktree_with_options(workspace_dir, &ScanHooks::default(), scan_opts)
        .expect("scan workspace");
    let inv_digest = compute_source_inventory_digest(&snap.sources, &snap.manifests);
    let dirty_hex = hex::encode(snap.digest.dirty_sig);
    let builder = WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &snap.sources,
        &snap.manifests,
    )
    .expect("build WorkspaceGraphBuilder");
    let ir = builder.graph();
    let ca = detect_communities(ir, &LeidenConfig::default()).expect("detect_communities");
    let (_, leiden_graph, _) = project_graph_ir(ir).expect("project_graph_ir");
    let connected = verify_connected_communities(&leiden_graph, &ca.node_communities_vec);

    let exec_id = build_execution_identity(
        "static_full_build",
        "workspace_full_build",
        Some(inv_digest),
        Some(dirty_hex),
        scan_opts.enabled_langs_mask,
        "not_applicable",
        "FreshLeidenDefault",
        vec!["static_full_build".to_string()],
        None,
        run_tag,
    );
    let telemetry_json = json!({
        "schema_version": 2,
        "availability": "not_applicable_static_full_build",
        "present": false,
    });
    export_from_in_memory_ir(
        out_dir,
        exec_id,
        ir,
        &ca,
        connected,
        Some(true),
        None,
        None,
        Some((&snap.sources, "fresh_extract_from_same_scan_sources")),
        telemetry_json,
    )
}

pub struct IncrementalPredecessorCapture {
    pub pre_graph_ir: GraphIr,
    pub pre_source_inventory_digest_blake3: String,
    pub pre_community_decision: CommunityDecision,
}

pub fn capture_incremental_predecessor(
    builder: &WorkspaceGraphBuilder,
    pre_sources: &BTreeMap<String, Vec<u8>>,
    pre_manifests: &BTreeMap<String, Vec<u8>>,
    comm_policy: CommunityPolicy,
) -> IncrementalPredecessorCapture {
    let pre_graph_ir = builder.graph().clone();
    let pre_source_inventory_digest_blake3 =
        compute_source_inventory_digest(pre_sources, pre_manifests);
    let pre_community_decision = decide_or_recompute_communities(
        &pre_graph_ir,
        None,
        comm_policy,
        &LeidenConfig::default(),
    )
    .expect("predecessor decide_or_recompute_communities");
    IncrementalPredecessorCapture {
        pre_graph_ir,
        pre_source_inventory_digest_blake3,
        pre_community_decision,
    }
}

/// Mode 2: Actual in-memory incremental observation (exports the exact predecessor + mutated builder, report, and CommunityDecision).
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub fn export_incremental_observation(
    predecessor: &IncrementalPredecessorCapture,
    builder: &WorkspaceGraphBuilder,
    inc_report: &IncrementalUpdateReport,
    comm_decision: &CommunityDecision,
    declared_comm_policy: CommunityPolicy,
    current_sources_and_manifests: Option<(&BTreeMap<String, Vec<u8>>, &BTreeMap<String, Vec<u8>>)>,
    enabled_langs_mask: u32,
    mutation_sequence: Vec<String>,
    out_dir: &Path,
    run_tag: Option<&str>,
) -> NeutralExportSummary {
    let ir = builder.graph();
    let (_, leiden_graph, _) = project_graph_ir(ir).expect("project_graph_ir");
    let connected =
        verify_connected_communities(&leiden_graph, &comm_decision.assignment.node_communities_vec);
    let inv_digest = current_sources_and_manifests
        .map(|(srcs, mans)| compute_source_inventory_digest(srcs, mans));
    let policy_str = format!("{declared_comm_policy:?}");
    let mut exec_id = build_execution_identity(
        "incremental_in_memory",
        "workspace_apply_changes",
        inv_digest.clone(),
        None,
        enabled_langs_mask,
        "not_applicable",
        &policy_str,
        mutation_sequence,
        None,
        run_tag,
    );
    // Bind predecessor inventory into execution_id as well
    let mut h = blake3::Hasher::new();
    h.update(exec_id.execution_id.as_bytes());
    h.update(b"\0");
    h.update(predecessor.pre_source_inventory_digest_blake3.as_bytes());
    exec_id.execution_id = hex::encode(&h.finalize().as_bytes()[..16]);

    let telemetry_json = json!({
        "schema_version": 2,
        "availability": "incremental_in_memory_only",
        "present": true,
        "predecessor_lineage": "same_in_process_builder_before_apply_changes",
        "pre_source_inventory_digest_blake3": predecessor.pre_source_inventory_digest_blake3,
        "post_source_inventory_digest_blake3": inv_digest,
        "incremental_report": inc_report,
        "cache_stats": Value::Null,
        "pre_community_decision": {
            "recomputed": predecessor.pre_community_decision.recomputed,
            "edge_delta": predecessor.pre_community_decision.edge_delta,
            "baseline_edges": predecessor.pre_community_decision.baseline_edges,
            "community_count": predecessor.pre_community_decision.assignment.community_count,
        },
        "community_decision": {
            "recomputed": comm_decision.recomputed,
            "edge_delta": comm_decision.edge_delta,
            "baseline_edges": comm_decision.baseline_edges,
            "community_count": comm_decision.assignment.community_count,
        },
    });
    let mut summary = export_from_in_memory_ir(
        out_dir,
        exec_id.clone(),
        ir,
        &comm_decision.assignment,
        connected,
        Some(comm_decision.recomputed),
        Some(comm_decision.edge_delta),
        Some(comm_decision.baseline_edges),
        current_sources_and_manifests
            .map(|(s, _)| (s, "separately_derived_from_post_mutation_source_bytes")),
        telemetry_json,
    );

    let id_val = serde_json::to_value(&exec_id).unwrap();
    let pre_ir_json = json!({
        "schema_version": 2,
        "availability": "available",
        "execution_identity": id_val,
        "predecessor_lineage": "same_in_process_builder_before_apply_changes",
        "graph_origin": "same_builder_before_apply_changes",
        "pre_source_inventory_digest_blake3": predecessor.pre_source_inventory_digest_blake3,
        "graph_ir": predecessor.pre_graph_ir,
    });
    fs::write(
        out_dir.join("pre_update_graph_ir.json"),
        serde_json::to_vec_pretty(&pre_ir_json).unwrap(),
    )
    .unwrap();
    summary.files_written.push("pre_update_graph_ir.json".to_string());

    let deps_json = json!({
        "schema_version": 2,
        "availability": "available",
        "execution_identity": id_val,
        "predecessor_lineage": "same_in_process_builder_before_apply_changes",
        "before": predecessor.pre_graph_ir.dependencies,
        "after": ir.dependencies,
        "invalidations": inc_report.invalidations,
    });
    fs::write(
        out_dir.join("file_dependencies_before_after.json"),
        serde_json::to_vec_pretty(&deps_json).unwrap(),
    )
    .unwrap();
    summary
        .files_written
        .push("file_dependencies_before_after.json".to_string());

    summary
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FingerprintVerifyCase {
    pub case_id: String,
    pub rel_path: String,
    pub symbol_hint: String,
    pub before_bytes: Vec<u8>,
    pub after_bytes: Vec<u8>,
    #[serde(default)]
    pub extra_before_files: BTreeMap<String, Vec<u8>>,
    #[serde(default)]
    pub extra_after_files: BTreeMap<String, Vec<u8>>,
}

/// Mode 6: Actual Fingerprint & Anchor Verification Observation using `UnifiedSymbolResolver`.
pub fn export_fingerprint_and_anchor_verification(
    cases: &[FingerprintVerifyCase],
    out_dir: &Path,
    run_tag: Option<&str>,
) -> NeutralExportSummary {
    fs::create_dir_all(out_dir).expect("create verify out_dir");
    let resolver = UnifiedSymbolResolver::new();
    let mut results = Vec::new();
    let mut inv_h = blake3::Hasher::new();
    inv_h.update(b"jev-fp-verify-v1\0");

    for c in cases {
        let mut before_srcs = c.extra_before_files.clone();
        before_srcs.insert(c.rel_path.clone(), c.before_bytes.clone());
        let mut after_srcs = c.extra_after_files.clone();
        after_srcs.insert(c.rel_path.clone(), c.after_bytes.clone());

        let before_b3 = hex::encode(blake3::hash(&c.before_bytes).as_bytes());
        let after_b3 = hex::encode(blake3::hash(&c.after_bytes).as_bytes());
        inv_h.update(c.case_id.as_bytes());
        inv_h.update(before_b3.as_bytes());
        inv_h.update(after_b3.as_bytes());

        let b_before = GoGraphBuilder::build_full_from_map(&before_srcs).expect("build before GoGraphBuilder");
        let b_after = GoGraphBuilder::build_full_from_map(&after_srcs).expect("build after GoGraphBuilder");

        let ext_before = extract_go_file(&c.rel_path, &c.before_bytes);
        let ext_after = extract_go_file(&c.rel_path, &c.after_bytes);

        let before_file_sum = b_before.graph().files.get(&c.rel_path);
        let after_file_sum = b_after.graph().files.get(&c.rel_path);

        fn find_node<'a>(ir: &'a GraphIr, rel_path: &str, hint: &str) -> Option<&'a priornoesis_graph::IrNode> {
            ir.nodes
                .values()
                .find(|n| {
                    n.file_path == rel_path
                        && (n.canonical_key == hint || n.qualified_name == hint || n.name == hint)
                })
                .map(AsRef::as_ref)
        }
        let node_before = find_node(b_before.graph(), &c.rel_path, &c.symbol_hint);
        let node_after = find_node(b_after.graph(), &c.rel_path, &c.symbol_hint);

        let built_anchor = resolver.build_anchor_from_bytes(&c.rel_path, &c.before_bytes, Some(&c.symbol_hint));
        let (anchor_build_outcome, verify_outcome) = match &built_anchor {
            Ok(spec) => {
                let ver = resolver.verify_anchor_bytes(
                    &AnchorVerifyInput {
                        rel_path: &c.rel_path,
                        symbol_name: spec.symbol_name.as_deref(),
                        canonical_key: spec.canonical_key.as_deref(),
                        signature_hash: spec.signature_hash.as_deref(),
                        fp_v1_legacy: spec.fp_v1_legacy.as_deref(),
                        fp_v2_ast: spec.fp_v2_ast.as_deref(),
                    },
                    &c.after_bytes,
                );
                (
                    json!({
                        "status": "ok",
                        "symbol_name": spec.symbol_name,
                        "canonical_key": spec.canonical_key,
                        "signature_hash": spec.signature_hash,
                        "fp_v2_ast": spec.fp_v2_ast,
                    }),
                    json!({
                        "invoked_with_saved_identity": spec.canonical_key,
                        "invoked_with_saved_fp_v2_ast": spec.fp_v2_ast,
                        "anchor_state": serde_json::to_value(ver.state).unwrap(),
                    }),
                )
            }
            Err(e) => {
                // Also test verify_anchor_bytes using the extracted node identity & fp if present
                let direct_ver = node_before.map(|nb| {
                    let sig_h = nb.canonical_key.split('#').nth(2);
                    let ver = resolver.verify_anchor_bytes(
                        &AnchorVerifyInput {
                            rel_path: &c.rel_path,
                            symbol_name: Some(&nb.qualified_name),
                            canonical_key: Some(&nb.canonical_key),
                            signature_hash: sig_h,
                            fp_v1_legacy: None,
                            fp_v2_ast: nb.ast_v2_fp.as_deref(),
                        },
                        &c.after_bytes,
                    );
                    json!({
                        "invoked_with_saved_identity": nb.canonical_key,
                        "invoked_with_saved_fp_v2_ast": nb.ast_v2_fp,
                        "anchor_state": serde_json::to_value(ver.state).unwrap(),
                    })
                });
                (
                    json!({
                        "status": "error",
                        "error": e.to_string(),
                    }),
                    direct_ver.unwrap_or_else(|| json!({"availability": "unavailable_no_node_before"})),
                )
            }
        };

        results.push(json!({
            "case_id": c.case_id,
            "rel_path": c.rel_path,
            "symbol_hint": c.symbol_hint,
            "before_source_blake3": before_b3,
            "after_source_blake3": after_b3,
            "before_native_state": {
                "body_fp": before_file_sum.map(|s| &s.body_fp),
                "file_resolution_fp": node_before.map(|n| &n.resolution_fp),
                "resolved_file_resolution_fp": before_file_sum.map(|s| &s.resolution_fp),
                "ast_v2_fp": node_before.and_then(|n| n.ast_v2_fp.as_ref()),
                "identity_stability": node_before.map(|n| serde_json::to_value(n.identity_stability).unwrap()),
                "has_parse_error": node_before.map(|n| n.has_parse_error),
                "fresh_extract_build_meta": ext_before.build_meta,
            },
            "after_native_state": {
                "body_fp": after_file_sum.map(|s| &s.body_fp),
                "file_resolution_fp": node_after.map(|n| &n.resolution_fp),
                "resolved_file_resolution_fp": after_file_sum.map(|s| &s.resolution_fp),
                "ast_v2_fp": node_after.and_then(|n| n.ast_v2_fp.as_ref()),
                "identity_stability": node_after.map(|n| serde_json::to_value(n.identity_stability).unwrap()),
                "has_parse_error": node_after.map(|n| n.has_parse_error),
                "fresh_extract_build_meta": ext_after.build_meta,
            },
            "anchor_build_from_before": anchor_build_outcome,
            "anchor_verify_against_after": verify_outcome,
        }));
    }

    let inv_digest = hex::encode(inv_h.finalize().as_bytes());
    let exec_id = build_execution_identity(
        "fingerprint_anchor_verification",
        "unified_symbol_resolver_live",
        Some(inv_digest),
        None,
        priornoesis_graph::scanner::LANG_MASK_GO,
        "not_applicable",
        "not_applicable",
        cases.iter().map(|c| c.case_id.clone()).collect(),
        None,
        run_tag,
    );
    let out_doc = json!({
        "schema_version": 1,
        "availability": "available",
        "execution_identity": exec_id,
        "cases": results,
    });
    fs::write(
        out_dir.join("fingerprint_and_anchor_verification.json"),
        serde_json::to_vec_pretty(&out_doc).unwrap(),
    )
    .unwrap();
    NeutralExportSummary {
        execution_id: exec_id.execution_id,
        files_written: vec!["fingerprint_and_anchor_verification.json".to_string()],
    }
}

/// Mode 3 (external integration-test boundary): Explicitly reports crate-private API limitation without fabricating data.
pub fn export_hydrated_observation_external_unavailable(
    out_dir: &Path,
    enabled_langs_mask: u32,
    run_tag: Option<&str>,
) -> NeutralExportSummary {
    let exec_id = build_execution_identity(
        "hydrated_in_memory",
        "unavailable",
        None,
        None,
        enabled_langs_mask,
        "Enabled",
        "IncrementalHysteresis",
        vec![],
        None,
        run_tag,
    );
    let unavail = json!({
        "schema_version": 2,
        "availability": "unavailable_pub_crate_api",
        "reason": "IrCache::load_and_hydrate (crates/priornoesis-graph/src/ir_cache.rs:1055) and WorkspaceGraphBuilder::from_hydrated_snapshot are pub(crate); invoke crate-internal entrypoint `ckpt2b1a_hydrated_go_observation_cli` (`cargo test -p jev-graph --lib --features tier1a-langs,lang-go -- go_hydrated_observation_tests::ckpt2b1a_hydrated_go_observation_cli --ignored --exact`) for genuine hydrated GraphIr observations.",
    });
    write_six_artifacts(
        out_dir,
        &exec_id,
        unavail.clone(),
        unavail.clone(),
        unavail.clone(),
        unavail.clone(),
        unavail.clone(),
        unavail,
    )
}

fn wal_aware_file_stat(path: &Path) -> Value {
    match fs::metadata(path) {
        Ok(m) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                json!({
                    "path": path.file_name().and_then(|n| n.to_str()).unwrap_or(""),
                    "exists": true,
                    "dev": m.dev(),
                    "ino": m.ino(),
                    "size_bytes": m.len(),
                })
            }
            #[cfg(not(unix))]
            {
                json!({
                    "path": path.file_name().and_then(|n| n.to_str()).unwrap_or(""),
                    "exists": true,
                    "size_bytes": m.len(),
                })
            }
        }
        Err(_) => json!({
            "path": path.file_name().and_then(|n| n.to_str()).unwrap_or(""),
            "exists": false,
        }),
    }
}

/// Mode 4: Actual published CSR + PublishResult observation (never runs a hidden second WorkspaceGraphBuilder).
#[allow(clippy::too_many_arguments)]
pub fn export_published_csr_observation(
    worktree_dir: &Path,
    layout: &GraphWorktreeLayout,
    publish_result: &PublishResult,
    scan_opts: ScanOptions,
    cache_policy_str: &str,
    comm_policy: CommunityPolicy,
    mutation_sequence: Vec<String>,
    out_dir: &Path,
    run_tag: Option<&str>,
) -> NeutralExportSummary {
    let snap = scan_workspace_worktree_with_options(worktree_dir, &ScanHooks::default(), scan_opts)
        .expect("scan worktree for execution identity");
    let inv_digest = compute_source_inventory_digest(&snap.sources, &snap.manifests);
    let dirty_hex = hex::encode(snap.digest.dirty_sig);

    let (outcome_kind, generation_id, manifest) = match &publish_result.outcome {
        PublishOutcome::Published { generation_id, manifest } => {
            ("Published", *generation_id, manifest.clone())
        }
        PublishOutcome::ReusedExisting { generation_id, manifest } => {
            ("ReusedExisting", *generation_id, manifest.clone())
        }
    };

    let snap_path = layout.worktree_dir.join(&manifest.snapshot_file);
    let snap_bytes = fs::read(&snap_path).expect("read published .jev snapshot");
    let snap_sha256 = hex::encode({
        let d = blake3::hash(&snap_bytes);
        *d.as_bytes()
    });
    let (hdr, archived) =
        validate_framed_snapshot(&snap_bytes, None).expect("validate published CSR");
    let owned = OwnedCsrView::open_for_manifest(layout, &manifest).expect("OwnedCsrView");
    let mmap = unsafe { MmapCsrView::open_for_manifest(layout, &manifest) }.expect("MmapCsrView");
    assert_complete_normalized_csr_equivalent(
        &snap_bytes,
        Some((layout, &manifest)),
        &snap_bytes,
        Some((layout, &manifest)),
        &[],
    );

    let mut id_to_key = BTreeMap::new();
    let mut nodes_json = Vec::new();
    let mut sym_sidecar = Vec::new();
    let mut file_caps_json = Vec::new();
    let mut node_comms = BTreeMap::new();
    let mut file_comms = BTreeMap::new();

    for f_rec in archived.files.iter() {
        let f_path = arena_str(&archived.string_arena, f_rec.path_off.to_native(), f_rec.path_len.to_native());
        if let Some(fc) = owned.file_community_id(&f_path) {
            file_comms.insert(norm_rel(&f_path), fc);
        }
        if let Some(cap) = owned.file_capability(&f_path) {
            file_caps_json.push(json!({
                "file": norm_rel(&f_path),
                "language": cap.language,
                "analysis_tier": cap.analysis_tier,
                "parse_status": cap.parse_status,
                "symbol_resolution": cap.symbol_resolution,
                "call_graph": cap.call_graph,
                "unresolved_references_count": cap.unresolved_references,
            }));
        }
        for n in owned.symbols_in_file(&f_path) {
            id_to_key.insert(n.id.0, n.canonical_key.clone());
            let comm = owned.node_community_id(n.id);
            if let Some(c) = comm {
                node_comms.insert(n.canonical_key.clone(), c);
            }
            let is_mod = n.kind == "module";
            let is_go_init = !is_mod
                && lang_for_rel_path(&f_path) == "go"
                && n.kind == "function"
                && n.name == "init";
            let label_val = if is_go_init {
                parse_verified_sig_hash_ordinal(&n.canonical_key)
                    .map(|ord| json!(format!("init@{ord}")))
                    .unwrap_or(Value::Null)
            } else {
                json!(n.name)
            };
            nodes_json.push(json!({
                "id": n.canonical_key,
                "canonical_key": n.canonical_key,
                "source_file": norm_rel(&f_path),
                "start_line": n.start_line,
                "end_line": n.end_line,
                "label": label_val,
                "language": lang_for_rel_path(&f_path),
                "is_module": is_mod,
                "community": comm,
            }));
            sym_sidecar.push(json!({
                "canonical_key": n.canonical_key,
                "file": norm_rel(&f_path),
                "name": n.name,
                "kind": n.kind,
                "start_line": n.start_line,
                "end_line": n.end_line,
            }));
        }
    }

    let mut links_json = Vec::new();
    let mut edges_sidecar = Vec::new();
    for f_rec in archived.files.iter() {
        let f_path = arena_str(&archived.string_arena, f_rec.path_off.to_native(), f_rec.path_len.to_native());
        for sn in owned.symbols_in_file(&f_path) {
            for ce in owned.outgoing_compact_edges(sn.id) {
                let dst_key = &id_to_key[&ce.target_node];
                let rel_str = match ce.relation {
                    RelationKind::Calls => "calls",
                    RelationKind::ImportsFrom => "imports_from",
                    RelationKind::Inherits => "inherits",
                    RelationKind::References => "references",
                    RelationKind::IndirectCall => "indirect_call",
                    RelationKind::RationaleFor => "rationale_for",
                };
                links_json.push(json!({
                    "source": sn.canonical_key,
                    "target": dst_key,
                    "relation": rel_str,
                    "site_line": ce.source_line,
                    "language": lang_for_rel_path(&f_path),
                }));
                edges_sidecar.push(json!({
                    "src": sn.canonical_key,
                    "dst": dst_key,
                    "relation": rel_str,
                    "confidence": serde_json::to_value(ce.confidence).unwrap(),
                    "site_line": ce.source_line,
                }));
            }
        }
    }

    let exec_id = build_execution_identity(
        "published_csr",
        "published_jev_csr",
        Some(inv_digest),
        Some(dirty_hex),
        scan_opts.enabled_langs_mask,
        cache_policy_str,
        &format!("{comm_policy:?}"),
        mutation_sequence,
        None,
        run_tag,
    );

    let raw_ir_json = json!({
        "schema_version": 2,
        "availability": "not_exposed_by_publish_api",
        "reason": "GraphPublisher::publish_worktree_with_full_options returns PublishResult and writes framed .jev CSR; in-memory GraphIr is not returned.",
    });
    let track2_json = json!({
        "availability": "csr_projection_only",
        "nodes": nodes_json,
        "links": links_json,
        "unresolved_references": {
            "availability": "not_exposed_by_publish_api",
            "reason": "CSR snapshot stores CompactFileCapability.unresolved_references count only, not UnresolvedReference records."
        }
    });
    let extraction_json = json!({
        "schema_version": 2,
        "availability": "not_exposed_by_publish_api",
        "extraction_origin": "not_exposed_by_publish_api",
    });
    let comm_names = mmap.community_names();
    let communities_json = json!({
        "schema_version": 2,
        "availability": "available",
        "community_policy": format!("{comm_policy:?}"),
        "community_count": comm_names.len(),
        "community_names": comm_names,
        "node_communities": node_comms,
        "file_communities": file_comms,
        "connected_communities_verified": Value::Null,
        "recomputed": publish_result.cache_stats.community_recomputed,
        "edge_delta": publish_result.cache_stats.community_edge_delta,
        "baseline_edges": publish_result.cache_stats.community_baseline_edges,
    });
    let sidecar_json = json!({
        "schema_version": 2,
        "availability": "csr_subset_only",
        "symbols": sym_sidecar,
        "edges": edges_sidecar,
        "unresolved": {
            "availability": "not_exposed_by_publish_api",
        },
        "file_capabilities": file_caps_json,
    });
    let wal_path = layout.ir_cache_file.with_file_name("ir_cache.sqlite-wal");
    let shm_path = layout.ir_cache_file.with_file_name("ir_cache.sqlite-shm");
    let telemetry_json = json!({
        "schema_version": 2,
        "availability": "published_csr_telemetry",
        "present": true,
        "publish_outcome": outcome_kind,
        "generation_id": generation_id,
        "snapshot_file": manifest.snapshot_file,
        "snapshot_blake3": snap_sha256,
        "header_payload_blake3": hex::encode(hdr.payload_blake3),
        "durability": format!("{:?}", publish_result.durability),
        "owned_vs_mmap_csr_equivalent": true,
        "physical_cache_artifacts_wal_aware": [
            wal_aware_file_stat(&layout.ir_cache_file),
            wal_aware_file_stat(&wal_path),
            wal_aware_file_stat(&shm_path),
        ],
        "cache_stats": {
            "load_outcome": format!("{:?}", publish_result.cache_stats.load_outcome),
            "write_status": format!("{:?}", publish_result.cache_stats.write_status),
            "cache_hits": publish_result.cache_stats.cache_hits,
            "cache_misses": publish_result.cache_stats.cache_misses,
            "files_reparsed": publish_result.cache_stats.files_reparsed,
            "files_reresolved": publish_result.cache_stats.files_reresolved,
            "reset_count": publish_result.cache_stats.reset_count,
            "community_count": publish_result.cache_stats.community_count,
            "community_recomputed": publish_result.cache_stats.community_recomputed,
            "community_edge_delta": publish_result.cache_stats.community_edge_delta,
            "community_baseline_edges": publish_result.cache_stats.community_baseline_edges,
        },
    });
    write_six_artifacts(
        out_dir,
        &exec_id,
        raw_ir_json,
        track2_json,
        extraction_json,
        communities_json,
        sidecar_json,
        telemetry_json,
    )
}

/// Mode 5: Independent static full-build reference bound to a target `reference_for_execution_id`.
pub fn export_independent_reference_static(
    workspace_dir: &Path,
    out_dir: &Path,
    scan_opts: ScanOptions,
    reference_for_execution_id: &str,
    run_tag: Option<&str>,
) -> NeutralExportSummary {
    let snap = scan_workspace_worktree_with_options(workspace_dir, &ScanHooks::default(), scan_opts)
        .expect("scan reference workspace");
    let inv_digest = compute_source_inventory_digest(&snap.sources, &snap.manifests);
    let dirty_hex = hex::encode(snap.digest.dirty_sig);
    let builder = WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &snap.sources,
        &snap.manifests,
    )
    .expect("build reference WorkspaceGraphBuilder");
    let ir = builder.graph();
    let ca = detect_communities(ir, &LeidenConfig::default()).expect("detect_communities");
    let (_, leiden_graph, _) = project_graph_ir(ir).expect("project_graph_ir");
    let connected = verify_connected_communities(&leiden_graph, &ca.node_communities_vec);

    let exec_id = build_execution_identity(
        "independent_reference",
        "workspace_full_build",
        Some(inv_digest),
        Some(dirty_hex),
        scan_opts.enabled_langs_mask,
        "Bypass",
        "FreshLeidenDefault",
        vec!["independent_reference_full_build".to_string()],
        Some(reference_for_execution_id.to_string()),
        run_tag,
    );
    let telemetry_json = json!({
        "schema_version": 2,
        "availability": "independent_reference_full_build",
        "present": false,
        "reference_for_execution_id": reference_for_execution_id,
    });
    export_from_in_memory_ir(
        out_dir,
        exec_id,
        ir,
        &ca,
        connected,
        Some(true),
        None,
        None,
        Some((&snap.sources, "fresh_extract_from_same_scan_sources")),
        telemetry_json,
    )
}

fn arena_str(arena: &[u8], off: u32, len: u16) -> String {
    let s = off as usize;
    let e = s + (len as usize);
    std::str::from_utf8(&arena[s..e])
        .expect("valid utf8 in string_arena")
        .to_string()
}

fn read_manifest_and_bytes(layout: &GraphWorktreeLayout) -> (GraphManifest, Vec<u8>) {
    let raw = fs::read_to_string(&layout.manifest_file).expect("read manifest");
    let man: GraphManifest = serde_json::from_str(&raw).expect("parse manifest");
    let bytes = fs::read(layout.worktree_dir.join(&man.snapshot_file)).expect("read .jev");
    (man, bytes)
}

/// Convenience wrapper comparing two published `GraphWorktreeLayout` directories.
pub fn assert_complete_normalized_csr_layouts_equivalent(
    layout_a: &GraphWorktreeLayout,
    layout_b: &GraphWorktreeLayout,
    search_tokens: &[&str],
) {
    let (man_a, bytes_a) = read_manifest_and_bytes(layout_a);
    let (man_b, bytes_b) = read_manifest_and_bytes(layout_b);
    assert_complete_normalized_csr_equivalent(
        &bytes_a,
        Some((layout_a, &man_a)),
        &bytes_b,
        Some((layout_b, &man_b)),
        search_tokens,
    );
}

pub fn assert_complete_normalized_csr_equivalent(
    bytes_a: &[u8],
    layout_a: Option<(&GraphWorktreeLayout, &GraphManifest)>,
    bytes_b: &[u8],
    layout_b: Option<(&GraphWorktreeLayout, &GraphManifest)>,
    search_tokens: &[&str],
) {
    let (ha, aa) = validate_framed_snapshot(bytes_a, None).expect("validate A");
    let (hb, ab) = validate_framed_snapshot(bytes_b, None).expect("validate B");

    // Invariant IndexHeader fields (all except generation_id, built_at_unix, header_checksum, payload_blake3)
    assert_eq!(ha.magic, hb.magic);
    assert_eq!(ha.format_version, hb.format_version);
    assert_eq!(ha.abi_flags, hb.abi_flags);
    assert_eq!(ha.git_oid_len, hb.git_oid_len);
    assert_eq!(ha.git_head_oid, hb.git_head_oid);
    assert_eq!(ha.dirty_sig, hb.dirty_sig);
    assert_eq!(ha.ast_coverage_bps, hb.ast_coverage_bps);

    assert_complete_archived_payload_eq(aa, ab);

    let (oa, ob) = match (layout_a, layout_b) {
        (Some((la, man_a)), Some((lb, man_b))) => (
            OwnedCsrView::open_for_manifest(la, man_a).unwrap(),
            OwnedCsrView::open_for_manifest(lb, man_b).unwrap(),
        ),
        _ => (
            OwnedCsrView::from_bytes(bytes_a).unwrap(),
            OwnedCsrView::from_bytes(bytes_b).unwrap(),
        ),
    };

    // Open MmapCsrView either via layout manifest or temp immutable file
    let _tmp_mmap_dir: Option<TempDir>;
    let (ma, mb) = match (layout_a, layout_b) {
        (Some((la, man_a)), Some((lb, man_b))) => {
            _tmp_mmap_dir = None;
            (
                unsafe { MmapCsrView::open_for_manifest(la, man_a) }.unwrap(),
                unsafe { MmapCsrView::open_for_manifest(lb, man_b) }.unwrap(),
            )
        }
        _ => {
            let td = TempDir::new().unwrap();
            let pa = td.path().join("a.jev");
            let pb = td.path().join("b.jev");
            fs::write(&pa, bytes_a).unwrap();
            fs::write(&pb, bytes_b).unwrap();
            let va = unsafe { MmapCsrView::open_immutable_snapshot_unchecked_lifetime(&pa, None) }
                .unwrap();
            let vb = unsafe { MmapCsrView::open_immutable_snapshot_unchecked_lifetime(&pb, None) }
                .unwrap();
            _tmp_mmap_dir = Some(td);
            (va, vb)
        }
    };

    let all_files: Vec<String> = aa
        .files
        .iter()
        .map(|f| arena_str(&aa.string_arena, f.path_off.to_native(), f.path_len.to_native()))
        .collect();

    assert_reader_views_equivalent(&oa, &ob, &ma, &mb, &all_files, search_tokens);
}

fn assert_complete_archived_payload_eq(
    aa: &ArchivedCsrGraphSnapshot,
    ab: &ArchivedCsrGraphSnapshot,
) {
    assert_eq!(aa.files.len(), ab.files.len());
    assert_eq!(aa.file_capabilities.len(), ab.file_capabilities.len());
    for (fa, fb) in aa.files.iter().zip(ab.files.iter()) {
        let pa = arena_str(&aa.string_arena, fa.path_off.to_native(), fa.path_len.to_native());
        let pb = arena_str(&ab.string_arena, fb.path_off.to_native(), fb.path_len.to_native());
        assert_eq!(pa, pb);
        assert_eq!(fa.kind, fb.kind);
        assert_eq!(fa.community_id.to_native(), fb.community_id.to_native());
        assert_eq!(fa.node_range.0.to_native(), fb.node_range.0.to_native());
        assert_eq!(fa.node_range.1.to_native(), fb.node_range.1.to_native());
        assert_ne!(fa.kind, FileKind::Unknown as u8, "unexpected Unknown kind for {pa}");
    }
    for (ca, cb) in aa.file_capabilities.iter().zip(ab.file_capabilities.iter()) {
        assert_eq!(ca.language, cb.language);
        assert_eq!(ca.analysis_tier, cb.analysis_tier);
        assert_eq!(ca.parse_status, cb.parse_status);
        assert_eq!(ca.symbol_resolution, cb.symbol_resolution);
        assert_eq!(ca.call_graph, cb.call_graph);
        assert_eq!(
            ca.unresolved_references.to_native(),
            cb.unresolved_references.to_native()
        );
    }

    assert_eq!(aa.nodes.len(), ab.nodes.len());
    for (na, nb) in aa.nodes.iter().zip(ab.nodes.iter()) {
        assert_eq!(na.file_id.to_native(), nb.file_id.to_native());
        assert_eq!(
            arena_str(&aa.string_arena, na.canonical_key_off.to_native(), na.canonical_key_len.to_native()),
            arena_str(&ab.string_arena, nb.canonical_key_off.to_native(), nb.canonical_key_len.to_native())
        );
        assert_eq!(
            arena_str(&aa.string_arena, na.label_off.to_native(), na.label_len.to_native()),
            arena_str(&ab.string_arena, nb.label_off.to_native(), nb.label_len.to_native())
        );
        assert_eq!(
            arena_str(&aa.string_arena, na.rationale_off.to_native(), na.rationale_len.to_native()),
            arena_str(&ab.string_arena, nb.rationale_off.to_native(), nb.rationale_len.to_native())
        );
        assert_eq!(na.start_line.to_native(), nb.start_line.to_native());
        assert_eq!(na.end_line.to_native(), nb.end_line.to_native());
        assert_eq!(na.community_id.to_native(), nb.community_id.to_native());
        assert_eq!(na.ast_fp, nb.ast_fp);
        assert_eq!(na.is_file_node, nb.is_file_node);
    }

    assert_eq!(
        aa.out_offsets.iter().map(|x| x.to_native()).collect::<Vec<_>>(),
        ab.out_offsets.iter().map(|x| x.to_native()).collect::<Vec<_>>()
    );
    assert_eq!(
        aa.out_edges.iter().map(|e| (e.target_node.to_native(), e.relation as u8, e.confidence as u8, e.source_line.to_native())).collect::<Vec<_>>(),
        ab.out_edges.iter().map(|e| (e.target_node.to_native(), e.relation as u8, e.confidence as u8, e.source_line.to_native())).collect::<Vec<_>>()
    );
    assert_eq!(
        aa.in_offsets.iter().map(|x| x.to_native()).collect::<Vec<_>>(),
        ab.in_offsets.iter().map(|x| x.to_native()).collect::<Vec<_>>()
    );
    assert_eq!(
        aa.in_edges.iter().map(|e| (e.target_node.to_native(), e.relation as u8, e.confidence as u8, e.source_line.to_native())).collect::<Vec<_>>(),
        ab.in_edges.iter().map(|e| (e.target_node.to_native(), e.relation as u8, e.confidence as u8, e.source_line.to_native())).collect::<Vec<_>>()
    );

    assert_eq!(aa.terms.len(), ab.terms.len());
    for (ta, tb) in aa.terms.iter().zip(ab.terms.iter()) {
        assert_eq!(
            arena_str(&aa.string_arena, ta.0.to_native(), ta.1.to_native()),
            arena_str(&ab.string_arena, tb.0.to_native(), tb.1.to_native())
        );
    }
    assert_eq!(
        aa.term_idf_q16.iter().map(|x| x.to_native()).collect::<Vec<_>>(),
        ab.term_idf_q16.iter().map(|x| x.to_native()).collect::<Vec<_>>()
    );
    assert_eq!(
        aa.posting_offsets.iter().map(|x| x.to_native()).collect::<Vec<_>>(),
        ab.posting_offsets.iter().map(|x| x.to_native()).collect::<Vec<_>>()
    );
    assert_eq!(
        aa.posting_file_ids.iter().map(|x| x.to_native()).collect::<Vec<_>>(),
        ab.posting_file_ids.iter().map(|x| x.to_native()).collect::<Vec<_>>()
    );
    assert_eq!(
        aa.posting_scores_q16.iter().map(|x| x.to_native()).collect::<Vec<_>>(),
        ab.posting_scores_q16.iter().map(|x| x.to_native()).collect::<Vec<_>>()
    );
    assert_eq!(aa.community_names.len(), ab.community_names.len());
    for (ta, tb) in aa.community_names.iter().zip(ab.community_names.iter()) {
        assert_eq!(
            arena_str(&aa.string_arena, ta.0.to_native(), ta.1.to_native()),
            arena_str(&ab.string_arena, tb.0.to_native(), tb.1.to_native())
        );
    }
}

fn assert_reader_views_equivalent(
    oa: &OwnedCsrView,
    ob: &OwnedCsrView,
    ma: &MmapCsrView,
    mb: &MmapCsrView,
    all_files: &[String],
    search_tokens: &[&str],
) {
    assert_eq!(oa.source_revision(), ob.source_revision());
    assert_eq!(ma.source_revision(), mb.source_revision());
    assert_eq!(oa.source_revision(), ma.source_revision());

    assert_eq!(oa.node_count(), ob.node_count());
    assert_eq!(ma.node_count(), mb.node_count());
    assert_eq!(oa.node_count(), ma.node_count());

    assert_eq!(oa.edge_count(), ob.edge_count());
    assert_eq!(ma.edge_count(), mb.edge_count());
    assert_eq!(oa.edge_count(), ma.edge_count());

    assert_eq!(oa.community_names(), ob.community_names());
    assert_eq!(ma.community_names(), mb.community_names());
    assert_eq!(oa.community_names(), ma.community_names());

    let mut id_oa = BTreeMap::new();
    let mut id_ob = BTreeMap::new();
    let mut id_ma = BTreeMap::new();
    let mut id_mb = BTreeMap::new();

    for f in all_files {
        assert_eq!(oa.file_capability(f), ob.file_capability(f));
        assert_eq!(ma.file_capability(f), mb.file_capability(f));
        assert_eq!(oa.file_capability(f), ma.file_capability(f));

        assert_eq!(oa.file_community_id(f), ob.file_community_id(f));
        assert_eq!(ma.file_community_id(f), mb.file_community_id(f));
        assert_eq!(oa.file_community_id(f), ma.file_community_id(f));

        let soa = oa.symbols_in_file(f);
        let sob = ob.symbols_in_file(f);
        let sma = ma.symbols_in_file(f);
        let smb = mb.symbols_in_file(f);
        assert_eq!(soa, sob);
        assert_eq!(sma, smb);
        assert_eq!(soa, sma);

        for n in &soa {
            assert_eq!(oa.lookup_symbol(&n.canonical_key).as_ref(), Some(n));
            assert_eq!(ob.lookup_symbol(&n.canonical_key).as_ref(), Some(n));
            assert_eq!(ma.lookup_symbol(&n.canonical_key).as_ref(), Some(n));
            assert_eq!(mb.lookup_symbol(&n.canonical_key).as_ref(), Some(n));
            assert_eq!(oa.node_community_id(n.id), ob.node_community_id(n.id));
            assert_eq!(ma.node_community_id(n.id), mb.node_community_id(n.id));
            assert_eq!(oa.node_community_id(n.id), ma.node_community_id(n.id));
            id_oa.insert(n.id.0, n.canonical_key.clone());
            id_ob.insert(n.id.0, n.canonical_key.clone());
            id_ma.insert(n.id.0, n.canonical_key.clone());
            id_mb.insert(n.id.0, n.canonical_key.clone());
        }
    }
    assert_eq!(id_oa.len(), oa.node_count());
    assert_eq!(id_ma.len(), ma.node_count());

    for f in all_files {
        for n in oa.symbols_in_file(f) {
            let norm_out = |v: &dyn Fn() -> Vec<_>, map: &BTreeMap<u32, String>| {
                let mut rows: Vec<(String, u8, u8, u32)> = v()
                    .into_iter()
                    .map(|e: priornoesis_graph::csr::CompactEdge| {
                        (map[&e.target_node].clone(), e.relation as u8, e.confidence as u8, e.source_line)
                    })
                    .collect();
                rows.sort();
                rows
            };
            let oa_out = norm_out(&|| oa.outgoing_compact_edges(n.id), &id_oa);
            let ob_out = norm_out(&|| ob.outgoing_compact_edges(n.id), &id_ob);
            let ma_out = norm_out(&|| ma.outgoing_compact_edges(n.id), &id_ma);
            let mb_out = norm_out(&|| mb.outgoing_compact_edges(n.id), &id_mb);
            assert_eq!(oa_out, ob_out);
            assert_eq!(ma_out, mb_out);
            assert_eq!(oa_out, ma_out);

            let oa_in = norm_out(&|| oa.incoming_compact_edges(n.id), &id_oa);
            let ob_in = norm_out(&|| ob.incoming_compact_edges(n.id), &id_ob);
            let ma_in = norm_out(&|| ma.incoming_compact_edges(n.id), &id_ma);
            let mb_in = norm_out(&|| mb.incoming_compact_edges(n.id), &id_mb);
            assert_eq!(oa_in, ob_in);
            assert_eq!(ma_in, mb_in);
            assert_eq!(oa_in, ma_in);

            let norm_g_out = |edges: Vec<priornoesis_graph::GraphEdgeRef>, map: &BTreeMap<u32, String>| {
                let mut rows: Vec<(String, String, u8, u8)> = edges
                    .into_iter()
                    .map(|e| (map[&e.src.0].clone(), map[&e.dst.0].clone(), e.relation as u8, e.confidence as u8))
                    .collect();
                rows.sort();
                rows
            };
            assert_eq!(
                norm_g_out(oa.outgoing_edges(n.id), &id_oa),
                norm_g_out(ma.outgoing_edges(n.id), &id_ma)
            );
            assert_eq!(
                norm_g_out(ob.outgoing_edges(n.id), &id_ob),
                norm_g_out(mb.outgoing_edges(n.id), &id_mb)
            );
            assert_eq!(
                norm_g_out(oa.incoming_edges(n.id), &id_oa),
                norm_g_out(ma.incoming_edges(n.id), &id_ma)
            );
            assert_eq!(
                norm_g_out(ob.incoming_edges(n.id), &id_ob),
                norm_g_out(mb.incoming_edges(n.id), &id_mb)
            );
        }
    }

    if !search_tokens.is_empty() {
        let query: Vec<String> = search_tokens.iter().map(|s| (*s).to_string()).collect();
        let norm_hits = |hits: Vec<priornoesis_graph::SearchHit>, map: &BTreeMap<u32, String>| {
            hits.into_iter()
                .map(|h| (map[&h.node_id.0].clone(), h.score.to_bits()))
                .collect::<Vec<_>>()
        };
        let hoa = norm_hits(oa.search_terms(&query, 16), &id_oa);
        let hob = norm_hits(ob.search_terms(&query, 16), &id_ob);
        let hma = norm_hits(ma.search_terms(&query, 16), &id_ma);
        let hmb = norm_hits(mb.search_terms(&query, 16), &id_mb);
        assert_eq!(hoa, hob);
        assert_eq!(hma, hmb);
        assert_eq!(hoa, hma);
    }
}
