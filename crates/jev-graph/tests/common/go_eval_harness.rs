//! Test-only neutral Go evaluation exporter.
//! Exposes existing public `jev-graph` structures without reading ground truth,
//! embedding acceptance thresholds, or coupling to any specific corpus.

use jev_graph::go_lang::extract_go_file;
use jev_graph::ir::{
    GraphIr, IncrementalUpdateReport, NodeIdentityKind, UnresolvedRefReason,
};
use jev_graph::ir_cache::PublishCacheStats;
use jev_graph::leiden::{detect_communities, verify_connected_communities, project_graph_ir, CommunityAssignment};
use jev_graph::scanner::{scan_workspace_worktree_with_options, ScanHooks, ScanOptions};
use jev_graph::{LeidenConfig, RelationKind, WorkspaceGraphBuilder};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

pub struct NeutralExportSummary {
    pub files_written: Vec<String>,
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

pub fn project_track2_candidate(
    ir: &GraphIr,
    ca: Option<&CommunityAssignment>,
    include_modules: bool,
) -> Value {
    // Precompute per-file lexical-order ordinals for top-level Go `init` declarations: `init@1`, `init@2`, ...
    let mut init_ordinals: BTreeMap<String, usize> = BTreeMap::new();
    let mut init_by_file: BTreeMap<&str, Vec<(u32, u32, &str)>> = BTreeMap::new();
    for (ck, n) in &ir.nodes {
        if n.identity_kind == NodeIdentityKind::Symbol
            && lang_for_rel_path(&n.file_path) == "go"
            && n.kind == "function"
            && n.container.is_none()
            && n.name == "init"
        {
            init_by_file
                .entry(n.file_path.as_str())
                .or_default()
                .push((n.start_line, n.end_line, ck.as_str()));
        }
    }
    for items in init_by_file.values_mut() {
        items.sort();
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
        let (label, sig_hash) = if is_mod {
            ("<module>".to_string(), None)
        } else if let Some(&ord) = init_ordinals.get(ck) {
            (format!("init@{ord}"), None)
        } else if lang == "rust" {
            (
                n.qualified_name.replace('.', "::"),
                ck.split('#').nth(2).map(|s| s.to_string()),
            )
        } else {
            (
                n.qualified_name.clone(),
                ck.split('#').nth(2).map(|s| s.to_string()),
            )
        };
        let community = ca.and_then(|c| c.node_communities.get(ck).copied());
        nodes.push(json!({
            "id": ck,
            "canonical_key": ck,
            "sig_hash": sig_hash,
            "source_file": norm_rel(&n.file_path),
            "start_line": n.start_line,
            "label": label,
            "language": lang,
            "is_module": is_mod,
            "community": community
        }));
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

    json!({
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
        "schema_version": 1,
        "symbols": symbols,
        "edges": edges,
        "unresolved": unresolved,
        "file_capabilities": file_capabilities,
    })
}

pub fn export_neutral_go_eval_bundle(
    workspace_dir: &Path,
    out_dir: &Path,
    scan_opts: ScanOptions,
    telemetry: Option<(&IncrementalUpdateReport, &PublishCacheStats, bool)>,
) -> NeutralExportSummary {
    fs::create_dir_all(out_dir).expect("create neutral export out_dir");
    let snap = scan_workspace_worktree_with_options(workspace_dir, &ScanHooks::default(), scan_opts)
        .expect("scan workspace");
    let builder = WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &snap.sources,
        &snap.manifests,
    )
    .expect("build WorkspaceGraphBuilder");
    let ir = builder.graph();
    let ca = detect_communities(ir, &LeidenConfig::default()).expect("detect_communities");
    let (_, leiden_graph, _) = project_graph_ir(ir).expect("project_graph_ir");
    let connected = verify_connected_communities(&leiden_graph, &ca.node_communities_vec);

    let mut go_extractions = Vec::new();
    for (rel, bytes) in &snap.sources {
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
                    "decl_start_byte": s.decl_start_byte,
                    "decl_end_byte": s.decl_end_byte,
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

    let raw_ir_json = serde_json::to_value(ir).expect("serialize GraphIr");
    let track2_json = project_track2_candidate(ir, Some(&ca), true);
    let extraction_json = json!({
        "schema_version": 1,
        "go_files": go_extractions,
    });
    let communities_json = json!({
        "schema_version": 1,
        "community_count": ca.community_count,
        "community_names": ca.community_names,
        "node_communities": ca.node_communities,
        "file_communities": ca.file_communities,
        "connected_communities_verified": connected,
    });
    let sidecar_json = build_semantic_sidecar(ir);
    let telemetry_json = match telemetry {
        Some((inc, cache_stats, csr_equiv)) => json!({
            "schema_version": 1,
            "present": true,
            "incremental_report": inc,
            "cache_stats": {
                "load_outcome": format!("{:?}", cache_stats.load_outcome),
                "write_status": format!("{:?}", cache_stats.write_status),
                "cache_hits": cache_stats.cache_hits,
                "cache_misses": cache_stats.cache_misses,
                "files_reparsed": cache_stats.files_reparsed,
                "files_reresolved": cache_stats.files_reresolved,
                "reset_count": cache_stats.reset_count,
                "community_count": cache_stats.community_count,
                "community_recomputed": cache_stats.community_recomputed,
                "community_edge_delta": cache_stats.community_edge_delta,
                "community_baseline_edges": cache_stats.community_baseline_edges,
            },
            "csr_semantic_equivalence_verified": csr_equiv,
        }),
        None => json!({
            "schema_version": 1,
            "present": false,
        }),
    };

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
        let p = out_dir.join(fname);
        fs::write(&p, serde_json::to_vec_pretty(&val).unwrap()).unwrap();
        written.push(fname.to_string());
    }
    NeutralExportSummary {
        files_written: written,
    }
}
