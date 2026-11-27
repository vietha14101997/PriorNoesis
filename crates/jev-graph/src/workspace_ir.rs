use crate::ir::{
    FileInvalidationRecord, FileIrSummary, GraphIr, IncrementalUpdateReport, InvalidationReason,
    IrEdge, IrInvariantError, IrNode, UnresolvedReference,
};
#[cfg(feature = "lang-python")]
use crate::python_ir::PythonGraphBuilder;
#[cfg(feature = "lang-rust")]
use crate::rust_ir::RustGraphBuilder;
#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
use crate::ts_js::TsJsDialect;
#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
use crate::ts_js_ir::TsJsGraphBuilder;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

fn normalize_ws_rel_path(rel: &str) -> String {
    rel.replace('\\', "/").trim_start_matches("./").to_string()
}

#[allow(dead_code)]
pub(crate) fn is_rust_manifest(rel: &str) -> bool {
    let p = normalize_ws_rel_path(rel);
    let fname = p.rsplit('/').next().unwrap_or(p.as_str());
    fname == "Cargo.toml"
}

#[allow(dead_code)]
pub(crate) fn is_ts_js_manifest(rel: &str) -> bool {
    let p = normalize_ws_rel_path(rel);
    let fname = p.rsplit('/').next().unwrap_or(p.as_str());
    matches!(fname, "tsconfig.json" | "jsconfig.json" | "package.json")
}

#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
fn project_ts_js_manifests(manifests: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, Vec<u8>> {
    manifests
        .iter()
        .filter(|(k, _)| is_ts_js_manifest(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

#[cfg(feature = "lang-rust")]
fn project_rust_manifests(manifests: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, Vec<u8>> {
    manifests
        .iter()
        .filter(|(k, _)| is_rust_manifest(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum FastDeltaOutcome {
    #[default]
    NotAttempted,
    Committed,
    ValidationRollbackFallback,
    PostCheckRollback,
}

#[derive(Debug, Clone)]
pub struct WorkspaceGraphBuilder {
    graph: GraphIr,
    manifests: BTreeMap<String, Vec<u8>>,
    #[cfg(feature = "lang-python")]
    py_builder: Option<PythonGraphBuilder>,
    #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
    ts_js_builder: Option<TsJsGraphBuilder>,
    #[cfg(feature = "lang-rust")]
    rust_builder: Option<RustGraphBuilder>,
    last_apply_fast_delta_outcome: FastDeltaOutcome,
}

fn workspace_waiter_key(ns: &str, raw_key: &str) -> String {
    match ns {
        "py" => format!("py:{raw_key}"),
        "tsjs" => {
            if raw_key.starts_with("tsjs:") {
                raw_key.to_string()
            } else {
                format!("tsjs:{raw_key}")
            }
        }
        "rs" => {
            if raw_key.starts_with("rs:") {
                raw_key.to_string()
            } else {
                format!("rs:{raw_key}")
            }
        }
        _ => format!("{ns}:{raw_key}"),
    }
}

pub fn merge_graph_irs(parts: &[(&str, &GraphIr)]) -> Result<GraphIr, IrInvariantError> {
    let mut merged = GraphIr::default();
    for (ns, part) in parts {
        for (rel, summary) in &part.files {
            if merged.files.contains_key(rel) {
                return Err(IrInvariantError::DanglingEdgeSource {
                    src: format!("duplicate file in workspace merge: {rel}"),
                });
            }
            merged.files.insert(rel.clone(), summary.clone());
        }
        for (ck, node) in &part.nodes {
            if merged.nodes.contains_key(ck) {
                return Err(IrInvariantError::DanglingEdgeSource {
                    src: format!("duplicate node in workspace merge: {ck}"),
                });
            }
            merged.nodes.insert(ck.clone(), node.clone());
        }
        merged.edges.extend(part.edges.iter().cloned());
        merged
            .unresolved_references
            .extend(part.unresolved_references.iter().cloned());
        for (f, deps) in &part.dependencies.forward_deps {
            merged
                .dependencies
                .forward_deps
                .entry(f.clone())
                .or_default()
                .extend(deps.iter().cloned());
        }
        for (k, waiters) in &part.dependencies.unresolved_module_waiters {
            let namespaced = workspace_waiter_key(ns, k);
            merged
                .dependencies
                .unresolved_module_waiters
                .entry(namespaced)
                .or_default()
                .extend(waiters.iter().cloned());
        }
    }
    merged.dependencies.rebuild_from_forward();
    merged.validate_invariants()?;
    Ok(merged)
}

fn edge_range_lower(prefix: &str) -> crate::ir::IrEdge {
    crate::ir::IrEdge {
        src: prefix.to_string(),
        dst: String::new(),
        relation: crate::RelationKind::Calls,
        confidence: crate::Confidence::Extracted,
        provenance: crate::ir::EdgeProvenance {
            kind: crate::ir::EdgeProvenanceKind::ExplicitImportModule,
            site_file: String::new(),
            site_line: 0,
            evidence: Vec::new(),
        },
    }
}

const FAST_DELTA_MAX_TOUCHED: usize = 32;

struct GraphDeltaUndoLog {
    old_files: BTreeMap<String, FileIrSummary>,
    old_nodes: BTreeMap<String, IrNode>,
    old_edges: Vec<IrEdge>,
    old_forward_deps: BTreeMap<String, BTreeSet<String>>,
    old_unresolved_refs: Vec<UnresolvedReference>,
    old_waiters: BTreeMap<String, BTreeSet<String>>,
    touched_waiter_keys: BTreeSet<String>,
    inserted_files: Vec<String>,
    inserted_node_keys: Vec<String>,
    inserted_edges: Vec<IrEdge>,
    inserted_forward_deps: Vec<String>,
    inserted_unresolved_refs: Vec<UnresolvedReference>,
}

impl GraphDeltaUndoLog {
    fn rollback(self, graph: &mut GraphIr) {
        for f in &self.inserted_files {
            graph.files.remove(f);
        }
        for k in &self.inserted_node_keys {
            graph.nodes.remove(k);
        }
        for e in &self.inserted_edges {
            graph.edges.remove(e);
        }
        for f in &self.inserted_forward_deps {
            if let Some(new_fwd) = graph.dependencies.forward_deps.remove(f) {
                for dep in new_fwd {
                    if let Some(revs) = graph.dependencies.reverse_deps.get_mut(&dep) {
                        revs.remove(f);
                        if revs.is_empty() {
                            graph.dependencies.reverse_deps.remove(&dep);
                        }
                    }
                }
            }
        }
        for u in &self.inserted_unresolved_refs {
            graph.unresolved_references.remove(u);
        }
        for k in &self.touched_waiter_keys {
            graph.dependencies.unresolved_module_waiters.remove(k);
        }

        graph.files.extend(self.old_files);
        graph.nodes.extend(self.old_nodes);
        graph.edges.extend(self.old_edges);
        for (f, old_fwd) in self.old_forward_deps {
            for dep in &old_fwd {
                if dep != &f {
                    graph
                        .dependencies
                        .reverse_deps
                        .entry(dep.clone())
                        .or_default()
                        .insert(f.clone());
                }
            }
            graph.dependencies.forward_deps.insert(f, old_fwd);
        }
        graph.unresolved_references.extend(self.old_unresolved_refs);
        graph
            .dependencies
            .unresolved_module_waiters
            .extend(self.old_waiters);
    }
}

fn stage_partition_delta_with_undo(
    graph: &mut GraphIr,
    ns: &str,
    part: &GraphIr,
    touched: &BTreeSet<String>,
) -> (GraphDeltaUndoLog, bool) {
    let mut undo = GraphDeltaUndoLog {
        old_files: BTreeMap::new(),
        old_nodes: BTreeMap::new(),
        old_edges: Vec::new(),
        old_forward_deps: BTreeMap::new(),
        old_unresolved_refs: Vec::new(),
        old_waiters: BTreeMap::new(),
        touched_waiter_keys: BTreeSet::new(),
        inserted_files: Vec::new(),
        inserted_node_keys: Vec::new(),
        inserted_edges: Vec::new(),
        inserted_forward_deps: Vec::new(),
        inserted_unresolved_refs: Vec::new(),
    };
    let mut ownership_ok = true;

    for f in touched {
        if let Some(old_f) = graph.files.remove(f) {
            undo.old_files.insert(f.clone(), old_f);
        }
        let prefix = format!("{f}::");
        let keys_to_remove: Vec<String> = graph
            .nodes
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .map(|(k, _)| k.clone())
            .collect();
        for k in keys_to_remove {
            if let Some(node) = graph.nodes.remove(&k) {
                if node.file_path != *f || node.canonical_key != k {
                    ownership_ok = false;
                }
                undo.old_nodes.insert(k, node);
            }
        }
        let low = edge_range_lower(&prefix);
        let mut file_edges = Vec::new();
        for e in graph.edges.range(low..) {
            if !e.src.starts_with(&prefix) {
                break;
            }
            file_edges.push(e.clone());
        }
        for e in file_edges {
            if e.provenance.site_file != *f || !undo.old_nodes.contains_key(&e.src) {
                ownership_ok = false;
            }
            graph.edges.remove(&e);
            undo.old_edges.push(e);
        }
        if let Some(old_fwd) = graph.dependencies.forward_deps.remove(f) {
            for dep in &old_fwd {
                if let Some(revs) = graph.dependencies.reverse_deps.get_mut(dep) {
                    revs.remove(f);
                    if revs.is_empty() {
                        graph.dependencies.reverse_deps.remove(dep);
                    }
                }
            }
            undo.old_forward_deps.insert(f.clone(), old_fwd);
        }
    }

    if !graph.unresolved_references.is_empty() {
        let mut kept = BTreeSet::new();
        for u in std::mem::take(&mut graph.unresolved_references) {
            if touched.contains(&u.file) {
                undo.old_unresolved_refs.push(u);
            } else {
                kept.insert(u);
            }
        }
        graph.unresolved_references = kept;
    }

    if !graph.dependencies.unresolved_module_waiters.is_empty() {
        let ns_prefix = format!("{ns}:");
        let existing_keys: Vec<String> = graph
            .dependencies
            .unresolved_module_waiters
            .range(ns_prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&ns_prefix))
            .map(|(k, _)| k.clone())
            .collect();
        for k in existing_keys {
            let has_touched = graph
                .dependencies
                .unresolved_module_waiters
                .get(&k)
                .is_some_and(|w| touched.iter().any(|f| w.contains(f)));
            if has_touched {
                if let Some(mut w) = graph.dependencies.unresolved_module_waiters.remove(&k) {
                    undo.touched_waiter_keys.insert(k.clone());
                    undo.old_waiters.insert(k.clone(), w.clone());
                    for f in touched {
                        w.remove(f);
                    }
                    if !w.is_empty() {
                        graph.dependencies.unresolved_module_waiters.insert(k, w);
                    }
                }
            }
        }
    }

    for f in touched {
        if let Some(summary) = part.files.get(f) {
            if graph.files.contains_key(f) {
                ownership_ok = false;
            } else {
                graph.files.insert(f.clone(), summary.clone());
                undo.inserted_files.push(f.clone());
            }
        }
        let prefix = format!("{f}::");
        for (k, node) in part
            .nodes
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
        {
            if node.file_path != *f || node.canonical_key != *k || graph.nodes.contains_key(k) {
                ownership_ok = false;
                continue;
            }
            graph.nodes.insert(k.clone(), node.clone());
            undo.inserted_node_keys.push(k.clone());
        }
        let low = edge_range_lower(&prefix);
        for e in part.edges.range(low..) {
            if !e.src.starts_with(&prefix) {
                break;
            }
            let src_owned = part.nodes.get(&e.src).is_some_and(|n| n.file_path == *f);
            if e.provenance.site_file != *f || !src_owned || graph.edges.contains(e) {
                ownership_ok = false;
                continue;
            }
            graph.edges.insert(e.clone());
            undo.inserted_edges.push(e.clone());
        }
        if let Some(new_fwd) = part.dependencies.forward_deps.get(f) {
            if graph.dependencies.forward_deps.contains_key(f) {
                ownership_ok = false;
            } else {
                graph
                    .dependencies
                    .forward_deps
                    .insert(f.clone(), new_fwd.clone());
                undo.inserted_forward_deps.push(f.clone());
                for dep in new_fwd {
                    if dep != f {
                        graph
                            .dependencies
                            .reverse_deps
                            .entry(dep.clone())
                            .or_default()
                            .insert(f.clone());
                    }
                }
            }
        }
    }

    if !part.unresolved_references.is_empty() {
        for u in &part.unresolved_references {
            if touched.contains(&u.file) && graph.unresolved_references.insert(u.clone()) {
                undo.inserted_unresolved_refs.push(u.clone());
            }
        }
    }
    if !part.dependencies.unresolved_module_waiters.is_empty() {
        for (k, waiters) in &part.dependencies.unresolved_module_waiters {
            let namespaced = workspace_waiter_key(ns, k);
            for w in waiters {
                if touched.contains(w) {
                    if undo.touched_waiter_keys.insert(namespaced.clone()) {
                        if let Some(existing) =
                            graph.dependencies.unresolved_module_waiters.get(&namespaced)
                        {
                            undo.old_waiters.insert(namespaced.clone(), existing.clone());
                        }
                    }
                    graph
                        .dependencies
                        .unresolved_module_waiters
                        .entry(namespaced.clone())
                        .or_default()
                        .insert(w.clone());
                }
            }
        }
    }

    (undo, ownership_ok)
}

fn validate_touched_slice_invariants(
    graph: &GraphIr,
    touched: &BTreeSet<String>,
    touched_waiter_keys: &BTreeSet<String>,
) -> bool {
    let mut unres_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for u in &graph.unresolved_references {
        if touched.contains(&u.file) {
            if !graph.files.contains_key(&u.file) {
                return false;
            }
            *unres_counts.entry(u.file.as_str()).or_insert(0) += 1;
        }
    }

    for f in touched {
        let prefix = format!("{f}::");
        let low = edge_range_lower(&prefix);
        if let Some(summary) = graph.files.get(f) {
            if summary.rel_path != *f {
                return false;
            }
            let actual_unres = unres_counts.get(f.as_str()).copied().unwrap_or(0);
            if summary.capability.unresolved_references as usize != actual_unres {
                return false;
            }
            for (k, node) in graph
                .nodes
                .range(prefix.clone()..)
                .take_while(|(k, _)| k.starts_with(&prefix))
            {
                if node.canonical_key != *k
                    || node.file_path != *f
                    || node.start_line > node.end_line
                {
                    return false;
                }
            }
            for e in graph.edges.range(low..) {
                if !e.src.starts_with(&prefix) {
                    break;
                }
                if e.provenance.site_file != *f
                    || !graph.files.contains_key(&e.provenance.site_file)
                    || e.confidence != e.provenance.kind.expected_confidence()
                    || !graph.nodes.contains_key(&e.src)
                    || !graph.nodes.contains_key(&e.dst)
                {
                    return false;
                }
            }
            if let Some(fwd) = graph.dependencies.forward_deps.get(f) {
                for dep in fwd {
                    if !graph.files.contains_key(dep) {
                        return false;
                    }
                    if dep != f
                        && !graph
                            .dependencies
                            .reverse_deps
                            .get(dep)
                            .is_some_and(|revs| revs.contains(f))
                    {
                        return false;
                    }
                }
            }
            if let Some(revs) = graph.dependencies.reverse_deps.get(f) {
                for rev in revs {
                    if !graph.files.contains_key(rev)
                        || !graph
                            .dependencies
                            .forward_deps
                            .get(rev)
                            .is_some_and(|fwd| fwd.contains(f))
                    {
                        return false;
                    }
                }
            }
        } else {
            if graph
                .nodes
                .range(prefix.clone()..)
                .next()
                .is_some_and(|(k, _)| k.starts_with(&prefix))
            {
                return false;
            }
            if graph
                .edges
                .range(low..)
                .next()
                .is_some_and(|e| e.src.starts_with(&prefix))
            {
                return false;
            }
            if graph.dependencies.forward_deps.contains_key(f)
                || graph.dependencies.reverse_deps.contains_key(f)
            {
                return false;
            }
        }
    }

    for wk in touched_waiter_keys {
        if let Some(waiters) = graph.dependencies.unresolved_module_waiters.get(wk) {
            if waiters.is_empty() || waiters.iter().any(|w| !graph.files.contains_key(w)) {
                return false;
            }
        }
    }

    true
}

fn fast_delta_preconditions_met(
    ws_graph: &GraphIr,
    ns: &str,
    next_part: &GraphIr,
    report: &IncrementalUpdateReport,
    other_parts: &[(&str, &GraphIr)],
    touched: &BTreeSet<String>,
) -> bool {
    if next_part.files.is_empty()
        || report.conservative_fallback_triggered
        || touched.is_empty()
        || touched.len() > FAST_DELTA_MAX_TOUCHED
    {
        return false;
    }

    // Authoritative touched-set completeness
    if !report.reparsed_files.is_subset(&report.reresolved_files)
        || !report.unchanged_reused_files.is_disjoint(touched)
        || report.unchanged_reused_files.len() + report.reresolved_files.len()
            != next_part.files.len()
    {
        return false;
    }
    for f in touched {
        if report.reresolved_files.contains(f) {
            if !next_part.files.contains_key(f) {
                return false;
            }
        } else if !report.removed_files.contains(f) || next_part.files.contains_key(f) {
            return false;
        }
    }

    // Cross-partition disjointness and `::` path / prefix collision guards
    for f in touched {
        if f.contains("::") {
            return false;
        }
        if other_parts.iter().any(|(_, g)| g.files.contains_key(f)) {
            return false;
        }
        let prefix = format!("{f}::");
        if ws_graph
            .files
            .range(prefix.clone()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with(&prefix))
        {
            return false;
        }
        if next_part
            .files
            .range(prefix.clone()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with(&prefix))
        {
            return false;
        }
    }

    // Waiter namespace ownership
    match ns {
        "tsjs"
            if next_part
                .dependencies
                .unresolved_module_waiters
                .keys()
                .any(|k| !k.starts_with("tsjs:")) =>
        {
            return false;
        }
        "rs" if next_part
            .dependencies
            .unresolved_module_waiters
            .keys()
            .any(|k| !k.starts_with("rs:")) =>
        {
            return false;
        }
        _ => {}
    }

    // Producer-grounded Rust foreign-source edge guard (`RustTraitImpl` in `rust_ir.rs:L2469-2518`).
    // Proof:
    // - `python_ir.rs` (all 17 `IrEdge::new` sites) and `ts_js_ir.rs` (all 10 `IrEdge::new` sites)
    //   always emit `e.src` prefixed by `{e.provenance.site_file}::`.
    // - `rust_ir.rs` satisfies this at 7/8 sites, while `L2509` (`RustTraitImpl`) can resolve `ty_ck`
    //   via `imported_types` (`rust_ir.rs:L2433`, sole insertion site), whose defining `target_file`
    //   is always inserted into `fdeps` (`rust_ir.rs:L2358, L2369`). Thus any foreign-`src` edge
    //   with `site_file == f` (`f` in `touched`) in `ws_graph` or `next_part` has `e.src` prefixed
    //   by `{dep}::` for some `dep` in `old_fwd[f] ∪ new_fwd[f]`.
    // Complexity:
    // - `0` for `py` and `tsjs`.
    // - For `rs`, let `D = touched ∪ ⋃_{f ∈ touched} (old_fwd[f] ∪ new_fwd[f])`. Scanning the
    //   `{dep}::` edge ranges in `ws_graph` and `next_part` costs
    //   `O(|D| * log |E| + Σ_{dep ∈ D} (deg_out_ws(dep) + deg_out_part(dep)))`.
    if ns == "rs" {
        let mut dep_prefixes: BTreeSet<&str> = BTreeSet::new();
        for f in touched {
            dep_prefixes.insert(f.as_str());
            if let Some(old_fwd) = ws_graph.dependencies.forward_deps.get(f) {
                for dep in old_fwd {
                    dep_prefixes.insert(dep.as_str());
                }
            }
            if let Some(new_fwd) = next_part.dependencies.forward_deps.get(f) {
                for dep in new_fwd {
                    dep_prefixes.insert(dep.as_str());
                }
            }
        }
        for dep in dep_prefixes {
            if dep.contains("::") {
                return false;
            }
            let prefix = format!("{dep}::");
            let low = edge_range_lower(&prefix);
            for e in ws_graph.edges.range(low.clone()..) {
                if !e.src.starts_with(&prefix) {
                    break;
                }
                if e.provenance.site_file != dep {
                    return false;
                }
            }
            for e in next_part.edges.range(low..) {
                if !e.src.starts_with(&prefix) {
                    break;
                }
                if e.provenance.site_file != dep {
                    return false;
                }
            }
        }
    }

    true
}

fn stage_and_verify_single_partition_delta<F>(
    ws_graph: &mut GraphIr,
    ns: &str,
    next_part: &GraphIr,
    report: &IncrementalUpdateReport,
    other_parts: &[(&str, &GraphIr)],
    post_merge_check: F,
    outcome: &mut FastDeltaOutcome,
) -> Result<(), IrInvariantError>
where
    F: FnOnce(&GraphIr) -> Result<(), IrInvariantError>,
{
    let mut touched = BTreeSet::new();
    touched.extend(report.reparsed_files.iter().cloned());
    touched.extend(report.reresolved_files.iter().cloned());
    touched.extend(report.removed_files.iter().cloned());

    let mut all_parts = other_parts.to_vec();
    if !next_part.files.is_empty() {
        all_parts.push((ns, next_part));
    }

    *outcome = FastDeltaOutcome::NotAttempted;

    if fast_delta_preconditions_met(ws_graph, ns, next_part, report, other_parts, &touched) {
        let (undo, ownership_ok) = stage_partition_delta_with_undo(ws_graph, ns, next_part, &touched);
        let mut exp_files = 0usize;
        let mut exp_nodes = 0usize;
        let mut exp_edges = 0usize;
        let mut exp_unres = 0usize;
        let mut exp_fwd = 0usize;
        let mut exp_rev = 0usize;
        let mut exp_waiters = 0usize;
        for (_, g) in &all_parts {
            exp_files += g.files.len();
            exp_nodes += g.nodes.len();
            exp_edges += g.edges.len();
            exp_unres += g.unresolved_references.len();
            exp_fwd += g.dependencies.forward_deps.len();
            exp_rev += g.dependencies.reverse_deps.len();
            exp_waiters += g.dependencies.unresolved_module_waiters.len();
        }

        let sums_match = ws_graph.files.len() == exp_files
            && ws_graph.nodes.len() == exp_nodes
            && ws_graph.edges.len() == exp_edges
            && ws_graph.unresolved_references.len() == exp_unres
            && ws_graph.dependencies.forward_deps.len() == exp_fwd
            && ws_graph.dependencies.reverse_deps.len() == exp_rev
            && ws_graph.dependencies.unresolved_module_waiters.len() == exp_waiters;

        if ownership_ok
            && sums_match
            && validate_touched_slice_invariants(ws_graph, &touched, &undo.touched_waiter_keys)
        {
            #[cfg(any(debug_assertions, test))]
            {
                match merge_graph_irs(&all_parts) {
                    Ok(expected) if *ws_graph == expected => {}
                    Ok(_) => {
                        undo.rollback(ws_graph);
                        panic!("fast-delta GraphIr diverged from merge_graph_irs");
                    }
                    Err(e) => {
                        undo.rollback(ws_graph);
                        panic!("merge_graph_irs failed while fast-delta checks passed: {e}");
                    }
                }
            }
            if let Err(err) = post_merge_check(ws_graph) {
                undo.rollback(ws_graph);
                *outcome = FastDeltaOutcome::PostCheckRollback;
                return Err(err);
            }
            *outcome = FastDeltaOutcome::Committed;
            return Ok(());
        }
        undo.rollback(ws_graph);
        *outcome = FastDeltaOutcome::ValidationRollbackFallback;
    }

    let merged = merge_graph_irs(&all_parts)?;
    post_merge_check(&merged)?;
    *ws_graph = merged;
    Ok(())
}

impl WorkspaceGraphBuilder {
    pub fn graph(&self) -> &GraphIr {
        &self.graph
    }

    pub fn into_graph(self) -> GraphIr {
        self.graph
    }

    #[cfg(all(
        test,
        feature = "lang-python",
        feature = "lang-typescript",
        feature = "lang-rust"
    ))]
    pub(crate) fn last_apply_fast_delta_outcome(&self) -> FastDeltaOutcome {
        self.last_apply_fast_delta_outcome
    }

    pub fn build_full_from_map_with_manifests(
        sources: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, IrInvariantError> {
        let mut norm_manifests = BTreeMap::new();
        for (rel, bytes) in manifests {
            norm_manifests.insert(normalize_ws_rel_path(rel), bytes.clone());
        }

        let mut py_sources = BTreeMap::new();
        let mut ts_js_sources = BTreeMap::new();
        let mut rust_sources = BTreeMap::new();

        for (raw_rel, bytes) in sources {
            let rel = normalize_ws_rel_path(raw_rel);
            if rel.ends_with(".py") || rel.ends_with(".pyi") {
                py_sources.insert(rel, bytes.clone());
            } else if rel.ends_with(".rs") {
                rust_sources.insert(rel, bytes.clone());
            } else {
                ts_js_sources.insert(rel, bytes.clone());
            }
        }

        #[cfg(feature = "lang-python")]
        let py_builder = if py_sources.is_empty() {
            None
        } else {
            Some(PythonGraphBuilder::build_full_from_map(&py_sources)?)
        };

        #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
        let ts_js_builder = {
            let has_enabled = ts_js_sources.keys().any(|k| {
                TsJsDialect::from_rel_path(k)
                    .and_then(|d| d.tree_sitter_language())
                    .is_some()
            });
            if has_enabled {
                let ts_manifests = project_ts_js_manifests(&norm_manifests);
                Some(TsJsGraphBuilder::build_full_from_map_with_manifests(
                    &ts_js_sources,
                    &ts_manifests,
                )?)
            } else {
                None
            }
        };

        #[cfg(feature = "lang-rust")]
        let rust_builder = if rust_sources.is_empty() {
            None
        } else {
            let rs_manifests = project_rust_manifests(&norm_manifests);
            Some(RustGraphBuilder::build_full_from_map_with_manifests(
                &rust_sources,
                &rs_manifests,
            )?)
        };

        let mut parts: Vec<(&str, &GraphIr)> = Vec::new();
        #[cfg(feature = "lang-python")]
        if let Some(ref b) = py_builder {
            parts.push(("py", b.graph()));
        }
        #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
        if let Some(ref b) = ts_js_builder {
            parts.push(("tsjs", b.graph()));
        }
        #[cfg(feature = "lang-rust")]
        if let Some(ref b) = rust_builder {
            parts.push(("rs", b.graph()));
        }

        let _ = (&py_sources, &ts_js_sources, &rust_sources);
        let graph = merge_graph_irs(&parts)?;
        Ok(Self {
            graph,
            manifests: norm_manifests,
            #[cfg(feature = "lang-python")]
            py_builder,
            #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
            ts_js_builder,
            #[cfg(feature = "lang-rust")]
            rust_builder,
            last_apply_fast_delta_outcome: FastDeltaOutcome::NotAttempted,
        })
    }

    pub fn build_full_from_dir(root: &Path) -> Result<Self, std::io::Error> {
        let mut sources = BTreeMap::new();
        let mut manifests = BTreeMap::new();
        fn walk(
            base: &Path,
            dir: &Path,
            sources: &mut BTreeMap<String, Vec<u8>>,
            manifests: &mut BTreeMap<String, Vec<u8>>,
        ) -> Result<(), std::io::Error> {
            for ent in std::fs::read_dir(dir)? {
                let ent = ent?;
                let p = ent.path();
                let name = ent.file_name();
                let nstr = name.to_string_lossy();
                if p.is_dir() {
                    if !matches!(
                        nstr.as_ref(),
                        ".git" | "target" | "node_modules" | "__pycache__" | ".venv" | "venv"
                    ) {
                        walk(base, &p, sources, manifests)?;
                    }
                } else if p.is_file() {
                    let rel = p
                        .strip_prefix(base)
                        .unwrap_or(&p)
                        .to_string_lossy()
                        .replace('\\', "/");
                    if matches!(
                        nstr.as_ref(),
                        "Cargo.toml" | "tsconfig.json" | "jsconfig.json" | "package.json"
                    ) {
                        manifests.insert(rel, std::fs::read(&p)?);
                    } else if rel.ends_with(".py")
                        || rel.ends_with(".pyi")
                        || rel.ends_with(".ts")
                        || rel.ends_with(".tsx")
                        || rel.ends_with(".mts")
                        || rel.ends_with(".cts")
                        || rel.ends_with(".d.ts")
                        || rel.ends_with(".js")
                        || rel.ends_with(".jsx")
                        || rel.ends_with(".mjs")
                        || rel.ends_with(".cjs")
                        || rel.ends_with(".rs")
                    {
                        sources.insert(rel, std::fs::read(&p)?);
                    }
                }
            }
            Ok(())
        }
        walk(root, root, &mut sources, &mut manifests)?;
        Self::build_full_from_map_with_manifests(&sources, &manifests)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
    }

    pub fn apply_changes(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        self.apply_changes_internal(
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
            |_| Ok(()),
        )
    }

    #[doc(hidden)]
    pub fn apply_changes_with_post_check<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        post_check: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr) -> Result<(), IrInvariantError>,
    {
        self.apply_changes_internal(
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
            post_check,
        )
    }

    fn apply_changes_internal<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        post_merge_check: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr) -> Result<(), IrInvariantError>,
    {
        self.last_apply_fast_delta_outcome = FastDeltaOutcome::NotAttempted;
        let mut combined = IncrementalUpdateReport::default();

        let mut ts_upd_manifests = BTreeMap::new();
        let mut ts_rem_manifests = BTreeSet::new();
        let mut rs_upd_manifests = BTreeMap::new();
        let mut rs_rem_manifests = BTreeSet::new();
        let mut ts_manifest_changed = false;
        let mut rs_manifest_changed = false;

        let mut next_manifests = if updated_manifests.is_empty() && removed_manifests.is_empty() {
            None
        } else {
            let mut nm = self.manifests.clone();
            for raw_p in removed_manifests {
                let p = normalize_ws_rel_path(raw_p);
                if nm.remove(&p).is_some() {
                    if is_rust_manifest(&p) {
                        rs_manifest_changed = true;
                        rs_rem_manifests.insert(p);
                    } else if is_ts_js_manifest(&p) {
                        ts_manifest_changed = true;
                        ts_rem_manifests.insert(p);
                    }
                }
            }
            for (raw_p, bytes) in updated_manifests {
                let p = normalize_ws_rel_path(raw_p);
                let changed = nm.get(&p) != Some(bytes);
                if is_rust_manifest(&p) {
                    nm.insert(p.clone(), bytes.clone());
                    if changed {
                        rs_manifest_changed = true;
                        rs_upd_manifests.insert(p, bytes.clone());
                    }
                } else if is_ts_js_manifest(&p) {
                    nm.insert(p.clone(), bytes.clone());
                    if changed {
                        ts_manifest_changed = true;
                        ts_upd_manifests.insert(p, bytes.clone());
                    }
                }
            }
            Some(nm)
        };

        let mut py_upd = BTreeMap::new();
        let mut py_rem = BTreeSet::new();
        let mut ts_upd = BTreeMap::new();
        let mut ts_rem = BTreeSet::new();
        let mut rs_upd = BTreeMap::new();
        let mut rs_rem = BTreeSet::new();

        for (raw_k, v) in updated_sources {
            let k = normalize_ws_rel_path(raw_k);
            if k.ends_with(".py") || k.ends_with(".pyi") {
                py_upd.insert(k, v.clone());
            } else if k.ends_with(".rs") {
                rs_upd.insert(k, v.clone());
            } else {
                ts_upd.insert(k, v.clone());
            }
        }
        for raw_k in removed_sources {
            let k = normalize_ws_rel_path(raw_k);
            if k.ends_with(".py") || k.ends_with(".pyi") {
                py_rem.insert(k);
            } else if k.ends_with(".rs") {
                rs_rem.insert(k);
            } else {
                ts_rem.insert(k);
            }
        }

        #[cfg(feature = "lang-python")]
        let py_changed = !py_upd.is_empty() || !py_rem.is_empty();
        #[cfg(not(feature = "lang-python"))]
        let py_changed = false;

        #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
        let ts_has_enabled_upd = ts_upd.keys().any(|k| {
            TsJsDialect::from_rel_path(k)
                .and_then(|d| d.tree_sitter_language())
                .is_some()
        });
        #[cfg(not(any(feature = "lang-typescript", feature = "lang-javascript")))]
        let ts_has_enabled_upd = false;

        #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
        let ts_changed = ts_has_enabled_upd || !ts_rem.is_empty() || ts_manifest_changed;
        #[cfg(not(any(feature = "lang-typescript", feature = "lang-javascript")))]
        let ts_changed = false;

        #[cfg(feature = "lang-rust")]
        let rs_changed = !rs_upd.is_empty() || !rs_rem.is_empty() || rs_manifest_changed;
        #[cfg(not(feature = "lang-rust"))]
        let rs_changed = false;

        let mutated_count =
            usize::from(py_changed) + usize::from(ts_changed) + usize::from(rs_changed);

        let fast_eligible = mutated_count == 1
            && !ts_manifest_changed
            && !rs_manifest_changed
            && {
                #[cfg(feature = "lang-python")]
                let ok_py = !py_changed || self.py_builder.is_some();
                #[cfg(not(feature = "lang-python"))]
                let ok_py = true;
                #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
                let ok_ts = !ts_changed || self.ts_js_builder.is_some();
                #[cfg(not(any(feature = "lang-typescript", feature = "lang-javascript")))]
                let ok_ts = true;
                #[cfg(feature = "lang-rust")]
                let ok_rs = !rs_changed || self.rust_builder.is_some();
                #[cfg(not(feature = "lang-rust"))]
                let ok_rs = true;
                ok_py && ok_ts && ok_rs
            };

        if fast_eligible {
            // Check cross-partition key disjointness before mutating the target builder.
            if py_changed {
                for k in py_upd.keys() {
                    let _ = k;
                    #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
                    if self
                        .ts_js_builder
                        .as_ref()
                        .is_some_and(|b| b.graph().files.contains_key(k))
                    {
                        return Err(IrInvariantError::DanglingEdgeSource {
                            src: format!("duplicate file in workspace merge: {k}"),
                        });
                    }
                    #[cfg(feature = "lang-rust")]
                    if self
                        .rust_builder
                        .as_ref()
                        .is_some_and(|b| b.graph().files.contains_key(k))
                    {
                        return Err(IrInvariantError::DanglingEdgeSource {
                            src: format!("duplicate file in workspace merge: {k}"),
                        });
                    }
                }
            } else if ts_changed {
                for k in ts_upd.keys() {
                    let _ = k;
                    #[cfg(feature = "lang-python")]
                    if self
                        .py_builder
                        .as_ref()
                        .is_some_and(|b| b.graph().files.contains_key(k))
                    {
                        return Err(IrInvariantError::DanglingEdgeSource {
                            src: format!("duplicate file in workspace merge: {k}"),
                        });
                    }
                    #[cfg(feature = "lang-rust")]
                    if self
                        .rust_builder
                        .as_ref()
                        .is_some_and(|b| b.graph().files.contains_key(k))
                    {
                        return Err(IrInvariantError::DanglingEdgeSource {
                            src: format!("duplicate file in workspace merge: {k}"),
                        });
                    }
                }
            } else if rs_changed {
                for k in rs_upd.keys() {
                    let _ = k;
                    #[cfg(feature = "lang-python")]
                    if self
                        .py_builder
                        .as_ref()
                        .is_some_and(|b| b.graph().files.contains_key(k))
                    {
                        return Err(IrInvariantError::DanglingEdgeSource {
                            src: format!("duplicate file in workspace merge: {k}"),
                        });
                    }
                    #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
                    if self
                        .ts_js_builder
                        .as_ref()
                        .is_some_and(|b| b.graph().files.contains_key(k))
                    {
                        return Err(IrInvariantError::DanglingEdgeSource {
                            src: format!("duplicate file in workspace merge: {k}"),
                        });
                    }
                }
            }

            let mut target_empty = false;
            let mut single_report = IncrementalUpdateReport::default();
            let ws_graph = &mut self.graph;
            let outcome_slot = &mut self.last_apply_fast_delta_outcome;

            #[cfg(feature = "lang-python")]
            if py_changed {
                #[allow(unused_mut)]
                let mut other_parts: Vec<(&str, &GraphIr)> = Vec::new();
                #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
                if let Some(ref b) = self.ts_js_builder {
                    let g = b.graph();
                    let n = g.files.len() as u64;
                    combined.parse_reused_file_count += n;
                    combined.fully_reused_file_count += n;
                    combined.unchanged_reused_files.extend(g.files.keys().cloned());
                    other_parts.push(("tsjs", g));
                }
                #[cfg(feature = "lang-rust")]
                if let Some(ref b) = self.rust_builder {
                    let g = b.graph();
                    let n = g.files.len() as u64;
                    combined.parse_reused_file_count += n;
                    combined.fully_reused_file_count += n;
                    combined.unchanged_reused_files.extend(g.files.keys().cloned());
                    other_parts.push(("rs", g));
                }
                if let Some(ref mut b) = self.py_builder {
                    let r = b.apply_changes_with_staged_check(&py_upd, &py_rem, |g, rep| {
                        stage_and_verify_single_partition_delta(
                            ws_graph,
                            "py",
                            g,
                            rep,
                            &other_parts,
                            post_merge_check,
                            outcome_slot,
                        )
                    })?;
                    target_empty = b.graph().files.is_empty();
                    single_report = r;
                }
            } else if ts_changed {
                #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
                {
                    #[allow(unused_mut)]
                let mut other_parts: Vec<(&str, &GraphIr)> = Vec::new();
                    if let Some(ref b) = self.py_builder {
                        let g = b.graph();
                        let n = g.files.len() as u64;
                        combined.parse_reused_file_count += n;
                        combined.fully_reused_file_count += n;
                        combined.unchanged_reused_files.extend(g.files.keys().cloned());
                        other_parts.push(("py", g));
                    }
                    #[cfg(feature = "lang-rust")]
                    if let Some(ref b) = self.rust_builder {
                        let g = b.graph();
                        let n = g.files.len() as u64;
                        combined.parse_reused_file_count += n;
                        combined.fully_reused_file_count += n;
                        combined.unchanged_reused_files.extend(g.files.keys().cloned());
                        other_parts.push(("rs", g));
                    }
                    if let Some(ref mut b) = self.ts_js_builder {
                        let r = b.apply_changes_with_staged_check(
                            &ts_upd,
                            &ts_rem,
                            &ts_upd_manifests,
                            &ts_rem_manifests,
                            |g, rep| {
                                stage_and_verify_single_partition_delta(
                                    ws_graph,
                                    "tsjs",
                                    g,
                                    rep,
                                    &other_parts,
                                    post_merge_check,
                                    outcome_slot,
                                )
                            },
                        )?;
                        target_empty = b.graph().files.is_empty();
                        single_report = r;
                    }
                }
            } else if rs_changed {
                #[cfg(feature = "lang-rust")]
                {
                    #[allow(unused_mut)]
                let mut other_parts: Vec<(&str, &GraphIr)> = Vec::new();
                    if let Some(ref b) = self.py_builder {
                        let g = b.graph();
                        let n = g.files.len() as u64;
                        combined.parse_reused_file_count += n;
                        combined.fully_reused_file_count += n;
                        combined.unchanged_reused_files.extend(g.files.keys().cloned());
                        other_parts.push(("py", g));
                    }
                    #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
                    if let Some(ref b) = self.ts_js_builder {
                        let g = b.graph();
                        let n = g.files.len() as u64;
                        combined.parse_reused_file_count += n;
                        combined.fully_reused_file_count += n;
                        combined.unchanged_reused_files.extend(g.files.keys().cloned());
                        other_parts.push(("tsjs", g));
                    }
                    if let Some(ref mut b) = self.rust_builder {
                        let r = b.apply_changes_with_staged_check(
                            &rs_upd,
                            &rs_rem,
                            &rs_upd_manifests,
                            &rs_rem_manifests,
                            |g, rep| {
                                stage_and_verify_single_partition_delta(
                                    ws_graph,
                                    "rs",
                                    g,
                                    rep,
                                    &other_parts,
                                    post_merge_check,
                                    outcome_slot,
                                )
                            },
                        )?;
                        target_empty = b.graph().files.is_empty();
                        single_report = r;
                    }
                }
            }

            #[cfg(not(feature = "lang-python"))]
            if ts_changed {
                #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
                {
                    #[allow(unused_mut)]
                let mut other_parts: Vec<(&str, &GraphIr)> = Vec::new();
                    #[cfg(feature = "lang-rust")]
                    if let Some(ref b) = self.rust_builder {
                        let g = b.graph();
                        let n = g.files.len() as u64;
                        combined.parse_reused_file_count += n;
                        combined.fully_reused_file_count += n;
                        combined.unchanged_reused_files.extend(g.files.keys().cloned());
                        other_parts.push(("rs", g));
                    }
                    if let Some(ref mut b) = self.ts_js_builder {
                        let r = b.apply_changes_with_staged_check(
                            &ts_upd,
                            &ts_rem,
                            &ts_upd_manifests,
                            &ts_rem_manifests,
                            |g, rep| {
                                stage_and_verify_single_partition_delta(
                                    ws_graph,
                                    "tsjs",
                                    g,
                                    rep,
                                    &other_parts,
                                    post_merge_check,
                                    outcome_slot,
                                )
                            },
                        )?;
                        target_empty = b.graph().files.is_empty();
                        single_report = r;
                    }
                }
            } else if rs_changed {
                #[cfg(feature = "lang-rust")]
                {
                    #[allow(unused_mut)]
                let mut other_parts: Vec<(&str, &GraphIr)> = Vec::new();
                    #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
                    if let Some(ref b) = self.ts_js_builder {
                        let g = b.graph();
                        let n = g.files.len() as u64;
                        combined.parse_reused_file_count += n;
                        combined.fully_reused_file_count += n;
                        combined.unchanged_reused_files.extend(g.files.keys().cloned());
                        other_parts.push(("tsjs", g));
                    }
                    if let Some(ref mut b) = self.rust_builder {
                        let r = b.apply_changes_with_staged_check(
                            &rs_upd,
                            &rs_rem,
                            &rs_upd_manifests,
                            &rs_rem_manifests,
                            |g, rep| {
                                stage_and_verify_single_partition_delta(
                                    ws_graph,
                                    "rs",
                                    g,
                                    rep,
                                    &other_parts,
                                    post_merge_check,
                                    outcome_slot,
                                )
                            },
                        )?;
                        target_empty = b.graph().files.is_empty();
                        single_report = r;
                    }
                }
            }

            let _ = outcome_slot;
            combined.merge_from(single_report);

            if target_empty {
                #[cfg(feature = "lang-python")]
                if py_changed {
                    self.py_builder = None;
                }
                #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
                if ts_changed {
                    self.ts_js_builder = None;
                }
                #[cfg(feature = "lang-rust")]
                if rs_changed {
                    self.rust_builder = None;
                }
            }

            if let Some(nm) = next_manifests.take() {
                self.manifests = nm;
            }
            return Ok(combined);
        }

        #[cfg(any(
            feature = "lang-typescript",
            feature = "lang-javascript",
            feature = "lang-rust"
        ))]
        let next_manifests_ref = next_manifests.as_ref().unwrap_or(&self.manifests);

        #[cfg(feature = "lang-python")]
        let mut next_py = if py_changed {
            self.py_builder.clone()
        } else {
            None
        };
        #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
        let mut next_ts_js = if ts_changed {
            self.ts_js_builder.clone()
        } else {
            None
        };
        #[cfg(feature = "lang-rust")]
        let mut next_rust = if rs_changed {
            self.rust_builder.clone()
        } else {
            None
        };

        #[cfg(feature = "lang-python")]
        if py_changed {
            if let Some(ref mut b) = next_py {
                let r = b.apply_changes(&py_upd, &py_rem)?;
                combined.merge_from(r);
                if b.graph().files.is_empty() {
                    next_py = None;
                }
            } else if !py_upd.is_empty() {
                let b = PythonGraphBuilder::build_full_from_map(&py_upd)?;
                let n = b.graph().files.len() as u64;
                combined.parsed_file_count += n;
                combined.resolved_file_count += n;
                if n > 0 {
                    combined.parser_init_count += 1;
                    combined.parse_call_count += n;
                }
                for f in b.graph().files.keys() {
                    combined.reparsed_files.insert(f.clone());
                    combined.reresolved_files.insert(f.clone());
                    combined.invalidations.push(FileInvalidationRecord {
                        file: f.clone(),
                        reasons: [InvalidationReason::FileAdded].into_iter().collect(),
                    });
                }
                next_py = Some(b);
            }
        } else if let Some(ref b) = self.py_builder {
            let n = b.graph().files.len() as u64;
            combined.parse_reused_file_count += n;
            combined.fully_reused_file_count += n;
            combined
                .unchanged_reused_files
                .extend(b.graph().files.keys().cloned());
        }

        #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
        if ts_changed {
            if let Some(ref mut b) = next_ts_js {
                let r = b.apply_changes(
                    &ts_upd,
                    &ts_rem,
                    &ts_upd_manifests,
                    &ts_rem_manifests,
                )?;
                combined.merge_from(r);
                if b.graph().files.is_empty() {
                    next_ts_js = None;
                }
            } else if ts_has_enabled_upd {
                let ts_manifests = project_ts_js_manifests(next_manifests_ref);
                let b = TsJsGraphBuilder::build_full_from_map_with_manifests(
                    &ts_upd,
                    &ts_manifests,
                )?;
                let n = b.graph().files.len() as u64;
                combined.parsed_file_count += n;
                combined.resolved_file_count += n;
                combined.parse_call_count += n;
                if n > 0 {
                    combined.parser_init_count += 1;
                }
                combined.conservative_fallback_triggered = true;
                for f in b.graph().files.keys() {
                    combined.reparsed_files.insert(f.clone());
                    combined.reresolved_files.insert(f.clone());
                    combined.invalidations.push(FileInvalidationRecord {
                        file: f.clone(),
                        reasons: [InvalidationReason::FileAdded].into_iter().collect(),
                    });
                }
                next_ts_js = Some(b);
            }
        } else if let Some(ref b) = self.ts_js_builder {
            let n = b.graph().files.len() as u64;
            combined.parse_reused_file_count += n;
            combined.fully_reused_file_count += n;
            combined
                .unchanged_reused_files
                .extend(b.graph().files.keys().cloned());
        }

        #[cfg(feature = "lang-rust")]
        if rs_changed {
            if let Some(ref mut b) = next_rust {
                let r = b.apply_changes(
                    &rs_upd,
                    &rs_rem,
                    &rs_upd_manifests,
                    &rs_rem_manifests,
                )?;
                combined.merge_from(r);
                if b.graph().files.is_empty() {
                    next_rust = None;
                }
            } else if !rs_upd.is_empty() {
                let rs_manifests = project_rust_manifests(next_manifests_ref);
                let b =
                    RustGraphBuilder::build_full_from_map_with_manifests(&rs_upd, &rs_manifests)?;
                let n = b.graph().files.len() as u64;
                combined.parsed_file_count += n;
                combined.resolved_file_count += n;
                combined.parse_call_count += n;
                if n > 0 {
                    combined.parser_init_count += 1;
                }
                combined.conservative_fallback_triggered = true;
                for f in b.graph().files.keys() {
                    combined.reparsed_files.insert(f.clone());
                    combined.reresolved_files.insert(f.clone());
                    combined.invalidations.push(FileInvalidationRecord {
                        file: f.clone(),
                        reasons: [InvalidationReason::FileAdded].into_iter().collect(),
                    });
                }
                next_rust = Some(b);
            }
        } else if let Some(ref b) = self.rust_builder {
            let n = b.graph().files.len() as u64;
            combined.parse_reused_file_count += n;
            combined.fully_reused_file_count += n;
            combined
                .unchanged_reused_files
                .extend(b.graph().files.keys().cloned());
        }

        let mut parts: Vec<(&str, &GraphIr)> = Vec::new();
        #[cfg(feature = "lang-python")]
        {
            let py_ref = if py_changed {
                next_py.as_ref()
            } else {
                self.py_builder.as_ref()
            };
            if let Some(b) = py_ref {
                parts.push(("py", b.graph()));
            }
        }
        #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
        {
            let ts_ref = if ts_changed {
                next_ts_js.as_ref()
            } else {
                self.ts_js_builder.as_ref()
            };
            if let Some(b) = ts_ref {
                parts.push(("tsjs", b.graph()));
            }
        }
        #[cfg(feature = "lang-rust")]
        {
            let rs_ref = if rs_changed {
                next_rust.as_ref()
            } else {
                self.rust_builder.as_ref()
            };
            if let Some(b) = rs_ref {
                parts.push(("rs", b.graph()));
            }
        }

        let merged = merge_graph_irs(&parts)?;
        post_merge_check(&merged)?;

        // Commit transactionally ONLY after merge + validate_invariants() + post_merge_check succeed
        self.graph = merged;
        if let Some(nm) = next_manifests {
            self.manifests = nm;
        }
        #[cfg(feature = "lang-python")]
        if py_changed {
            self.py_builder = next_py;
        }
        #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
        if ts_changed {
            self.ts_js_builder = next_ts_js;
        }
        #[cfg(feature = "lang-rust")]
        if rs_changed {
            self.rust_builder = next_rust;
        }
        let _ = (
            &py_upd,
            &py_rem,
            &ts_upd,
            &ts_rem,
            &rs_upd,
            &rs_rem,
            &ts_upd_manifests,
            &ts_rem_manifests,
            &rs_upd_manifests,
            &rs_rem_manifests,
            ts_manifest_changed,
            rs_manifest_changed,
            ts_has_enabled_upd,
        );
        Ok(combined)
    }

    pub(crate) fn cached_manifests(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.manifests
    }

    pub(crate) fn cached_file_digests(&self) -> BTreeMap<String, String> {
        self.graph
            .files
            .iter()
            .map(|(k, v)| (k.clone(), v.content_blake3.clone()))
            .collect()
    }

    pub(crate) fn export_cache_snapshot(
        &self,
    ) -> Result<Vec<crate::ir_cache::ExportedPartitionFile>, crate::ir_cache::IrCacheError> {
        let mut out = Vec::new();
        #[cfg(feature = "lang-python")]
        if let Some(ref b) = self.py_builder {
            out.extend(b.export_cache_entries()?);
        }
        #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
        if let Some(ref b) = self.ts_js_builder {
            out.extend(b.export_cache_entries()?);
        }
        #[cfg(feature = "lang-rust")]
        if let Some(ref b) = self.rust_builder {
            out.extend(b.export_cache_entries()?);
        }
        Ok(out)
    }

    pub(crate) fn from_hydrated_snapshot(
        files: &[crate::ir_cache::HydratedPartitionFile],
        manifests: &BTreeMap<String, Vec<u8>>,
        max_blob_bytes: usize,
        max_total_bytes: usize,
    ) -> Result<Self, crate::ir_cache::IrCacheError> {
        let mut py_entries: Vec<&crate::ir_cache::HydratedPartitionFile> = Vec::new();
        let mut ts_entries: Vec<&crate::ir_cache::HydratedPartitionFile> = Vec::new();
        let mut rs_entries: Vec<&crate::ir_cache::HydratedPartitionFile> = Vec::new();

        for f in files {
            match f.partition.as_str() {
                "python" => py_entries.push(f),
                "ts_js" => ts_entries.push(f),
                "rust" => rs_entries.push(f),
                other => {
                    return Err(crate::ir_cache::IrCacheError::Integrity(format!(
                        "unknown cached partition '{other}'"
                    )));
                }
            }
        }

        let mut decoded_acc = 0usize;

        #[cfg(feature = "lang-python")]
        let py_builder = if py_entries.is_empty() {
            None
        } else {
            Some(PythonGraphBuilder::from_hydrated_entries(
                &py_entries,
                max_blob_bytes,
                max_total_bytes,
                &mut decoded_acc,
            )?)
        };
        #[cfg(not(feature = "lang-python"))]
        if !py_entries.is_empty() {
            return Err(crate::ir_cache::IrCacheError::Integrity(
                "cached python entries present while lang-python is disabled".to_string(),
            ));
        }

        #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
        let ts_js_builder = if ts_entries.is_empty() {
            None
        } else {
            let ts_manifests = project_ts_js_manifests(manifests);
            Some(TsJsGraphBuilder::from_hydrated_entries(
                &ts_entries,
                ts_manifests,
                max_blob_bytes,
                max_total_bytes,
                &mut decoded_acc,
            )?)
        };
        #[cfg(not(any(feature = "lang-typescript", feature = "lang-javascript")))]
        if !ts_entries.is_empty() {
            return Err(crate::ir_cache::IrCacheError::Integrity(
                "cached ts_js entries present while ts/js features are disabled".to_string(),
            ));
        }

        #[cfg(feature = "lang-rust")]
        let rust_builder = if rs_entries.is_empty() {
            None
        } else {
            let rs_manifests = project_rust_manifests(manifests);
            Some(RustGraphBuilder::from_hydrated_entries(
                &rs_entries,
                rs_manifests,
                max_blob_bytes,
                max_total_bytes,
                &mut decoded_acc,
            )?)
        };
        #[cfg(not(feature = "lang-rust"))]
        if !rs_entries.is_empty() {
            return Err(crate::ir_cache::IrCacheError::Integrity(
                "cached rust entries present while lang-rust is disabled".to_string(),
            ));
        }

        let _ = (max_blob_bytes, max_total_bytes, &mut decoded_acc);
        let mut parts: Vec<(&str, &GraphIr)> = Vec::new();
        #[cfg(feature = "lang-python")]
        if let Some(ref b) = py_builder {
            parts.push(("py", b.graph()));
        }
        #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
        if let Some(ref b) = ts_js_builder {
            parts.push(("tsjs", b.graph()));
        }
        #[cfg(feature = "lang-rust")]
        if let Some(ref b) = rust_builder {
            parts.push(("rs", b.graph()));
        }

        let graph = merge_graph_irs(&parts)?;
        let mut norm_manifests = BTreeMap::new();
        for (rel, bytes) in manifests {
            norm_manifests.insert(normalize_ws_rel_path(rel), bytes.clone());
        }
        Ok(Self {
            graph,
            manifests: norm_manifests,
            #[cfg(feature = "lang-python")]
            py_builder,
            #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
            ts_js_builder,
            #[cfg(feature = "lang-rust")]
            rust_builder,
            last_apply_fast_delta_outcome: FastDeltaOutcome::NotAttempted,
        })
    }
}

#[cfg(all(
    test,
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-rust"
))]
mod tests {
    use super::*;

    #[test]
    fn p2a5_t24_failed_apply_changes_rolls_back_graph_builders_and_manifests() {
        let mut srcs = BTreeMap::new();
        srcs.insert("py_a.py".to_string(), b"def ok():\n    return 1\n".to_vec());
        let mut manifests = BTreeMap::new();
        manifests.insert(
            "tsconfig.json".to_string(),
            br#"{ "compilerOptions": { "moduleResolution": "NodeNext" } }"#.to_vec(),
        );

        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests)
            .expect("initial build");
        let orig_graph = ws.graph().clone();
        let orig_manifests = ws.manifests.clone();

        let mut upd_srcs = BTreeMap::new();
        upd_srcs.insert(
            "a.ts".to_string(),
            b"import { f } from './b';\nexport function go() { return f(); }\n".to_vec(),
        );
        upd_srcs.insert("b.ts".to_string(), b"export function f() { return 1; }\n".to_vec());
        let mut upd_manifests = BTreeMap::new();
        upd_manifests.insert(
            "tsconfig.json".to_string(),
            br#"{ "compilerOptions": { "moduleResolution": "bundler" } }"#.to_vec(),
        );

        let err = ws
            .apply_changes_internal(
                &upd_srcs,
                &BTreeSet::new(),
                &upd_manifests,
                &BTreeSet::new(),
                |_| {
                    Err(IrInvariantError::DanglingEdgeSource {
                        src: "injected_post_merge_failure".to_string(),
                    })
                },
            )
            .unwrap_err();
        assert!(matches!(err, IrInvariantError::DanglingEdgeSource { .. }));

        // Verify full rollback of graph, retained manifests, and sub-builders
        assert_eq!(ws.graph(), &orig_graph);
        assert_eq!(ws.manifests, orig_manifests);
        assert!(ws.ts_js_builder.is_none());

        // Subsequent valid update succeeds and matches a fresh full rebuild
        ws.apply_changes(&upd_srcs, &BTreeSet::new(), &upd_manifests, &BTreeSet::new())
            .expect("recovery update");
        for (k, v) in upd_srcs {
            srcs.insert(k, v);
        }
        for (k, v) in upd_manifests {
            manifests.insert(k, v);
        }
        let full = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests)
            .expect("fresh full build");
        assert_eq!(ws.graph(), full.graph());
        assert_eq!(ws.manifests, full.manifests);
    }

    #[test]
    fn ws1_fast_delta_outcomes_committed_post_check_rollback_and_recovery() {
        let mut srcs = BTreeMap::new();
        srcs.insert("py/a.py".to_string(), b"def p():\n    return 1\n".to_vec());
        srcs.insert(
            "ts/other.ts".to_string(),
            b"import { g1 } from './ghost';\nexport function other(): number { return g1(); }\n"
                .to_vec(),
        );
        srcs.insert(
            "ts/app.ts".to_string(),
            b"import { g2 } from './ghost';\nexport function app(): number { return g2(); }\n"
                .to_vec(),
        );
        srcs.insert(
            "rs/src/lib.rs".to_string(),
            b"pub fn top() -> i32 { 1 }\n".to_vec(),
        );
        let mut manifests = BTreeMap::new();
        manifests.insert(
            "tsconfig.json".to_string(),
            br#"{ "compilerOptions": { "moduleResolution": "bundler" } }"#.to_vec(),
        );
        manifests.insert(
            "rs/Cargo.toml".to_string(),
            b"[package]\nname = \"ws1_test\"\nversion = \"0.1.0\"\n".to_vec(),
        );

        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests)
            .expect("initial build");

        // 1. Clean single-partition edit -> Committed
        let mut upd1 = BTreeMap::new();
        upd1.insert(
            "ts/app.ts".to_string(),
            b"import { g2 } from './ghost';\nexport function app(): number { return g2() + 1; }\n"
                .to_vec(),
        );
        srcs.extend(upd1.clone());
        ws.apply_changes(&upd1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        assert_eq!(ws.last_apply_fast_delta_outcome(), FastDeltaOutcome::Committed);
        assert_eq!(
            ws.graph(),
            WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests)
                .unwrap()
                .graph()
        );

        // 2. Post-check failure on fast-delta path -> PostCheckRollback + exact pre-state restored
        let snap_before = ws.graph().clone();
        let mut upd_fail = BTreeMap::new();
        upd_fail.insert(
            "ts/app.ts".to_string(),
            b"export function app_renamed(): number { return 42; }\n".to_vec(),
        );
        let err = ws
            .apply_changes_with_post_check(
                &upd_fail,
                &BTreeSet::new(),
                &BTreeMap::new(),
                &BTreeSet::new(),
                |_| {
                    Err(IrInvariantError::DanglingEdgeSource {
                        src: "forced_post_check".to_string(),
                    })
                },
            )
            .unwrap_err();
        assert!(matches!(err, IrInvariantError::DanglingEdgeSource { .. }));
        assert_eq!(
            ws.last_apply_fast_delta_outcome(),
            FastDeltaOutcome::PostCheckRollback
        );
        assert_eq!(ws.graph(), &snap_before);
        assert!(ws
            .graph()
            .dependencies
            .unresolved_module_waiters
            .get("tsjs:./ghost")
            .is_some_and(|w| w.contains("ts/other.ts") && w.contains("ts/app.ts")));

        // 3. Subsequent valid edit recovers cleanly -> Committed
        srcs.extend(upd_fail.clone());
        ws.apply_changes(
            &upd_fail,
            &BTreeSet::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(ws.last_apply_fast_delta_outcome(), FastDeltaOutcome::Committed);
        assert_eq!(
            ws.graph(),
            WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests)
                .unwrap()
                .graph()
        );
    }

    #[test]
    fn ws1_fast_delta_32_vs_33_touched_boundary() {
        let mut srcs = BTreeMap::new();
        for i in 0..40 {
            srcs.insert(
                format!("ts/m_{i:02}.ts"),
                format!("export function f_{i}(): number {{ return {i}; }}\n").into_bytes(),
            );
        }
        srcs.insert(
            "rs/src/lib.rs".to_string(),
            b"pub fn r() -> i32 { 1 }\n".to_vec(),
        );

        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new())
            .expect("initial build");

        // 32 touched files -> Committed via fast-delta
        let mut upd32 = BTreeMap::new();
        for i in 0..32 {
            let p = format!("ts/m_{i:02}.ts");
            let b = format!("export function f_{i}(): number {{ return {}; }}\n", i + 100).into_bytes();
            upd32.insert(p.clone(), b.clone());
            srcs.insert(p, b);
        }
        ws.apply_changes(&upd32, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        assert_eq!(ws.last_apply_fast_delta_outcome(), FastDeltaOutcome::Committed);
        assert_eq!(
            ws.graph(),
            WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new())
                .unwrap()
                .graph()
        );

        // 33 touched files -> rejected pre-mutation (NotAttempted, NOT rollback), uses validated merge
        let mut upd33 = BTreeMap::new();
        for i in 0..33 {
            let p = format!("ts/m_{i:02}.ts");
            let b = format!("export function f_{i}(): number {{ return {}; }}\n", i + 200).into_bytes();
            upd33.insert(p.clone(), b.clone());
            srcs.insert(p, b);
        }
        ws.apply_changes(&upd33, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        assert_eq!(
            ws.last_apply_fast_delta_outcome(),
            FastDeltaOutcome::NotAttempted
        );
        assert_eq!(
            ws.graph(),
            WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new())
                .unwrap()
                .graph()
        );
    }

    #[test]
    fn ws1_double_colon_paths_rejected_before_mutation_without_rollback() {
        let mut srcs = BTreeMap::new();
        srcs.insert("a.py".to_string(), b"def alpha():\n    return 1\n".to_vec());
        srcs.insert(
            "a.py::extra.py".to_string(),
            b"def beta():\n    return 2\n".to_vec(),
        );
        srcs.insert(
            "dir::sub/c.py".to_string(),
            b"def gamma():\n    return 3\n".to_vec(),
        );
        srcs.insert(
            "rs/src/lib.rs".to_string(),
            b"pub fn r() -> i32 { 1 }\n".to_vec(),
        );

        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new())
            .expect("initial build");

        // Editing `a.py` detects prefix collision with `a.py::extra.py` pre-mutation -> NotAttempted
        let mut upd_a = BTreeMap::new();
        upd_a.insert("a.py".to_string(), b"def alpha_v2():\n    return 11\n".to_vec());
        srcs.extend(upd_a.clone());
        ws.apply_changes(&upd_a, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        assert_eq!(
            ws.last_apply_fast_delta_outcome(),
            FastDeltaOutcome::NotAttempted
        );
        assert!(ws.graph().files.contains_key("a.py::extra.py"));
        assert!(ws
            .graph()
            .nodes
            .contains_key("a.py::extra.py::beta#function"));
        assert_eq!(
            ws.graph(),
            WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new())
                .unwrap()
                .graph()
        );

        // Editing `dir::sub/c.py` (contains `::`) -> NotAttempted
        let mut upd_c = BTreeMap::new();
        upd_c.insert(
            "dir::sub/c.py".to_string(),
            b"def gamma_v2():\n    return 33\n".to_vec(),
        );
        srcs.extend(upd_c.clone());
        ws.apply_changes(&upd_c, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        assert_eq!(
            ws.last_apply_fast_delta_outcome(),
            FastDeltaOutcome::NotAttempted
        );
        assert_eq!(
            ws.graph(),
            WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new())
                .unwrap()
                .graph()
        );
    }

    #[test]
    fn ws1_validation_rollback_fallback_restores_exact_state() {
        let mut srcs = BTreeMap::new();
        srcs.insert(
            "py/a.py".to_string(),
            b"import missing_shared_mod\nfrom py import b\n\ndef p():\n    return b.q()\n"
                .to_vec(),
        );
        srcs.insert(
            "py/b.py".to_string(),
            b"import missing_shared_mod\n\ndef q():\n    return 2\n".to_vec(),
        );
        srcs.insert(
            "rs/src/lib.rs".to_string(),
            b"pub fn top() -> i32 { 1 }\n".to_vec(),
        );
        let ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new())
            .expect("initial build");

        let mut ws_graph = ws.graph().clone();
        let orig_ws_graph = ws_graph.clone();
        let py_part = ws.py_builder.as_ref().unwrap().graph().clone();
        let rs_part = ws.rust_builder.as_ref().unwrap().graph().clone();

        assert!(orig_ws_graph
            .dependencies
            .forward_deps
            .get("py/a.py")
            .is_some_and(|d| d.contains("py/b.py")));
        assert!(orig_ws_graph
            .dependencies
            .reverse_deps
            .get("py/b.py")
            .is_some_and(|r| r.contains("py/a.py")));
        assert!(orig_ws_graph
            .unresolved_references
            .iter()
            .any(|u| u.file == "py/a.py"));
        assert!(orig_ws_graph
            .dependencies
            .unresolved_module_waiters
            .get("py:missing_shared_mod")
            .is_some_and(|w| w.contains("py/a.py") && w.contains("py/b.py")));

        // Mutate all six state families for `py/a.py` AND inject an anomalous `site_file` mismatch
        // so `stage_partition_delta_with_undo` mutates every collection before `ownership_ok == false`
        // triggers `undo.rollback(ws_graph)`.
        let mut bad_next = py_part.clone();
        if let Some(sum) = bad_next.files.get_mut("py/a.py") {
            sum.content_blake3 = "mutated_hash".to_string();
            sum.body_fp = "mutated_body".to_string();
            sum.capability.unresolved_references = 2;
        }
        bad_next.nodes.insert(
            "py/a.py::extra_fn#function".to_string(),
            IrNode {
                canonical_key: "py/a.py::extra_fn#function".to_string(),
                file_path: "py/a.py".to_string(),
                module_name: "py.a".to_string(),
                container: None,
                name: "extra_fn".to_string(),
                qualified_name: "extra_fn".to_string(),
                kind: "function".to_string(),
                start_line: 10,
                end_line: 11,
                identity_kind: crate::ir::NodeIdentityKind::Symbol,
                identity_stability: crate::ir::IrIdentityStability::DurableCanonical,
                has_parse_error: false,
                ast_v2_fp: None,
                resolution_fp: "extra".to_string(),
                docstring: None,
            },
        );
        bad_next.edges.insert(IrEdge::new(
            "py/a.py::p#function",
            "py/a.py::extra_fn#function",
            crate::RelationKind::Calls,
            crate::ir::EdgeProvenanceKind::LexicalDirectCall,
            "py/a.py",
            5,
            vec!["extra_fn()".to_string()],
        ));
        bad_next.dependencies.forward_deps.remove("py/a.py");
        bad_next
            .unresolved_references
            .insert(crate::ir::UnresolvedReference {
                file: "py/a.py".to_string(),
                enclosing_symbol: Some("py/a.py::p#function".to_string()),
                line: 5,
                kind: crate::ir::UnresolvedRefKind::Call,
                raw_target: "ghost_call".to_string(),
                reason: crate::ir::UnresolvedRefReason::ExternalOrMissingModule,
            });
        if let Some(waiters) = bad_next
            .dependencies
            .unresolved_module_waiters
            .get_mut("missing_shared_mod")
        {
            waiters.remove("py/a.py");
        }
        bad_next
            .dependencies
            .unresolved_module_waiters
            .insert("new_waiter_mod".to_string(), ["py/a.py".to_string()].into_iter().collect());
        // Anomalous `site_file` mismatch triggers `ValidationRollbackFallback`.
        bad_next.edges.insert(IrEdge::new(
            "py/a.py::p#function",
            "py/b.py::q#function",
            crate::RelationKind::Calls,
            crate::ir::EdgeProvenanceKind::LexicalDirectCall,
            "py/b.py",
            1,
            vec!["q()".to_string()],
        ));
        let mut rep = IncrementalUpdateReport::default();
        rep.reparsed_files.insert("py/a.py".to_string());
        rep.reresolved_files.insert("py/a.py".to_string());
        rep.unchanged_reused_files.insert("py/b.py".to_string());

        // 1. Reject the fallback post-check so `*ws_graph = merged` does NOT run;
        //    this directly verifies `undo.rollback(ws_graph)` restored exact original state.
        let mut outcome = FastDeltaOutcome::NotAttempted;
        let err = stage_and_verify_single_partition_delta(
            &mut ws_graph,
            "py",
            &bad_next,
            &rep,
            &[("rs", &rs_part)],
            |_| {
                Err(IrInvariantError::DanglingEdgeSource {
                    src: "reject_fallback".to_string(),
                })
            },
            &mut outcome,
        )
        .unwrap_err();
        assert!(matches!(err, IrInvariantError::DanglingEdgeSource { .. }));
        assert_eq!(outcome, FastDeltaOutcome::ValidationRollbackFallback);
        assert_eq!(ws_graph, orig_ws_graph);

        // 2. Subsequent valid fallback commits `merged` cleanly.
        let mut outcome2 = FastDeltaOutcome::NotAttempted;
        stage_and_verify_single_partition_delta(
            &mut ws_graph,
            "py",
            &bad_next,
            &rep,
            &[("rs", &rs_part)],
            |_| Ok(()),
            &mut outcome2,
        )
        .expect("validated fallback succeeds");
        assert_eq!(outcome2, FastDeltaOutcome::ValidationRollbackFallback);
        let expected = merge_graph_irs(&[("py", &bad_next), ("rs", &rs_part)]).unwrap();
        assert_eq!(ws_graph, expected);
    }

    #[test]
    fn ws1_rust_foreign_src_trait_impl_guard_and_regression() {
        let mut manifests = BTreeMap::new();
        manifests.insert(
            "rs/Cargo.toml".to_string(),
            b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n".to_vec(),
        );
        let mut srcs = BTreeMap::new();
        srcs.insert(
            "rs/src/lib.rs".to_string(),
            b"pub mod a;\npub mod c;\n".to_vec(),
        );
        srcs.insert(
            "rs/src/a.rs".to_string(),
            b"pub struct Foo;\npub fn helper() -> i32 { 1 }\n".to_vec(),
        );
        srcs.insert(
            "rs/src/c.rs".to_string(),
            b"use crate::a::helper;\npub fn run() -> i32 { helper() }\n".to_vec(),
        );

        let mut ws =
            WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests)
                .expect("initial rust build");

        // 1. Control edit: body-only change in `rs/src/c.rs` exercises the Rust fast-delta path.
        let mut upd_ctrl = BTreeMap::new();
        upd_ctrl.insert(
            "rs/src/c.rs".to_string(),
            b"use crate::a::helper;\npub fn run() -> i32 { helper() + 1 }\n".to_vec(),
        );
        srcs.extend(upd_ctrl.clone());
        let rep_ctrl = ws
            .apply_changes(&upd_ctrl, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .expect("control edit");
        assert!(!rep_ctrl.conservative_fallback_triggered);
        assert_eq!(ws.last_apply_fast_delta_outcome(), FastDeltaOutcome::Committed);
        assert_eq!(
            ws.graph(),
            WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests)
                .unwrap()
                .graph()
        );

        // 2. New-only foreign-source contribution: `rs/src/b.rs` implements a local trait for `a::Foo`.
        let mut upd_add = BTreeMap::new();
        upd_add.insert(
            "rs/src/lib.rs".to_string(),
            b"pub mod a;\npub mod b;\npub mod c;\n".to_vec(),
        );
        upd_add.insert(
            "rs/src/b.rs".to_string(),
            b"use crate::a::Foo;\npub trait LocalTrait {}\nimpl LocalTrait for Foo {}\n".to_vec(),
        );
        srcs.extend(upd_add.clone());
        let _rep_add = ws
            .apply_changes(&upd_add, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .expect("add foreign-src trait impl");
        assert_eq!(
            ws.last_apply_fast_delta_outcome(),
            FastDeltaOutcome::NotAttempted
        );
        let trait_edge_v1 = ws
            .graph()
            .edges
            .iter()
            .find(|e| {
                e.src == "rs/src/a.rs::Foo#struct"
                    && e.provenance.site_file == "rs/src/b.rs"
                    && e.provenance.kind == crate::ir::EdgeProvenanceKind::RustTraitImpl
            })
            .expect("foreign-src RustTraitImpl edge present")
            .clone();
        assert_eq!(trait_edge_v1.provenance.site_line, 3);
        assert_eq!(
            ws.graph(),
            WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests)
                .unwrap()
                .graph()
        );

        // Snapshot state with `rs/src/b.rs` for direct guard isolation checks below.
        let ws_with_b_graph = ws.graph().clone();
        let rs_part_with_b = ws.rust_builder.as_ref().unwrap().graph().clone();

        // 3. Same-cardinality cross-file `RustTraitImpl` line shift on real builder:
        //    comments do not alter `body_fp` or `file_resolution_fp`, so `!conservative_fallback_triggered`.
        let mut upd_shift = BTreeMap::new();
        upd_shift.insert(
            "rs/src/b.rs".to_string(),
            b"use crate::a::Foo;\npub trait LocalTrait {}\n// shift impl line\n\nimpl LocalTrait for Foo {}\n"
                .to_vec(),
        );
        srcs.extend(upd_shift.clone());
        let rep_shift = ws
            .apply_changes(&upd_shift, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .expect("same-cardinality line shift");
        assert!(!rep_shift.conservative_fallback_triggered);
        assert!(rep_shift.reresolved_files.contains("rs/src/b.rs"));
        assert!(rep_shift.unchanged_reused_files.contains("rs/src/a.rs"));
        assert_eq!(
            ws.last_apply_fast_delta_outcome(),
            FastDeltaOutcome::NotAttempted
        );
        let trait_edge_v2 = ws
            .graph()
            .edges
            .iter()
            .find(|e| {
                e.src == "rs/src/a.rs::Foo#struct"
                    && e.provenance.site_file == "rs/src/b.rs"
                    && e.provenance.kind == crate::ir::EdgeProvenanceKind::RustTraitImpl
            })
            .expect("shifted foreign-src RustTraitImpl edge present");
        assert_eq!(trait_edge_v2.provenance.site_line, 5);
        assert_eq!(
            ws.graph(),
            WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests)
                .unwrap()
                .graph()
        );

        // 4. Removal of `rs/src/b.rs` on real builder.
        let mut upd_rem = BTreeMap::new();
        upd_rem.insert(
            "rs/src/lib.rs".to_string(),
            b"pub mod a;\npub mod c;\n".to_vec(),
        );
        let mut rem_b = BTreeSet::new();
        rem_b.insert("rs/src/b.rs".to_string());
        srcs.extend(upd_rem.clone());
        srcs.remove("rs/src/b.rs");
        let _rep_rem = ws
            .apply_changes(&upd_rem, &rem_b, &BTreeMap::new(), &BTreeSet::new())
            .expect("remove foreign-src file");
        assert_eq!(
            ws.last_apply_fast_delta_outcome(),
            FastDeltaOutcome::NotAttempted
        );
        assert!(!ws
            .graph()
            .edges
            .iter()
            .any(|e| e.provenance.site_file == "rs/src/b.rs"));
        assert_eq!(
            ws.graph(),
            WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests)
                .unwrap()
                .graph()
        );

        // 5. Direct `stage_and_verify_single_partition_delta` isolation checks with
        //    `conservative_fallback_triggered = false` (old-only, same-cardinality trait swap, removal).
        // 5a. Old-only foreign-source contribution (edge & forward_dep removed from `next_part`).
        let mut next_old_only = rs_part_with_b.clone();
        next_old_only.edges.remove(&trait_edge_v1);
        next_old_only.dependencies.forward_deps.remove("rs/src/b.rs");
        next_old_only.dependencies.rebuild_from_forward();
        let mut rep_iso = IncrementalUpdateReport::default();
        rep_iso.reparsed_files.insert("rs/src/b.rs".to_string());
        rep_iso.reresolved_files.insert("rs/src/b.rs".to_string());
        rep_iso.unchanged_reused_files.insert("rs/src/a.rs".to_string());
        rep_iso.unchanged_reused_files.insert("rs/src/c.rs".to_string());
        rep_iso.unchanged_reused_files.insert("rs/src/lib.rs".to_string());
        let mut ws_iso = ws_with_b_graph.clone();
        let mut out_iso = FastDeltaOutcome::Committed;
        stage_and_verify_single_partition_delta(
            &mut ws_iso,
            "rs",
            &next_old_only,
            &rep_iso,
            &[],
            |_| Ok(()),
            &mut out_iso,
        )
        .expect("old-only fallback succeeds");
        assert_eq!(out_iso, FastDeltaOutcome::NotAttempted);
        assert_eq!(ws_iso, merge_graph_irs(&[("rs", &next_old_only)]).unwrap());

        // 5b. Same-cardinality trait swap (`LocalTrait` -> `OtherTrait`, identical edge count).
        let mut next_swap = rs_part_with_b.clone();
        next_swap.nodes.insert(
            "rs/src/b.rs::OtherTrait#trait".to_string(),
            IrNode {
                canonical_key: "rs/src/b.rs::OtherTrait#trait".to_string(),
                file_path: "rs/src/b.rs".to_string(),
                module_name: "b".to_string(),
                container: None,
                name: "OtherTrait".to_string(),
                qualified_name: "OtherTrait".to_string(),
                kind: "trait".to_string(),
                start_line: 2,
                end_line: 2,
                identity_kind: crate::ir::NodeIdentityKind::Symbol,
                identity_stability: crate::ir::IrIdentityStability::DurableCanonical,
                has_parse_error: false,
                ast_v2_fp: None,
                resolution_fp: "other_trait".to_string(),
                docstring: None,
            },
        );
        next_swap.edges.remove(&trait_edge_v1);
        next_swap.edges.insert(IrEdge::new(
            "rs/src/a.rs::Foo#struct",
            "rs/src/b.rs::OtherTrait#trait",
            crate::RelationKind::Inherits,
            crate::ir::EdgeProvenanceKind::RustTraitImpl,
            "rs/src/b.rs",
            3,
            vec!["OtherTrait".to_string()],
        ));
        let mut ws_swap = ws_with_b_graph.clone();
        let mut out_swap = FastDeltaOutcome::Committed;
        stage_and_verify_single_partition_delta(
            &mut ws_swap,
            "rs",
            &next_swap,
            &rep_iso,
            &[],
            |_| Ok(()),
            &mut out_swap,
        )
        .expect("same-cardinality trait swap fallback succeeds");
        assert_eq!(out_swap, FastDeltaOutcome::NotAttempted);
        assert_eq!(ws_swap, merge_graph_irs(&[("rs", &next_swap)]).unwrap());

        // 5c. Removal (`rs/src/b.rs` in `removed_files`) with `conservative_fallback_triggered = false`.
        let mut next_removed = rs_part_with_b;
        next_removed.files.remove("rs/src/b.rs");
        for k in [
            "rs/src/b.rs::<module>#module",
            "rs/src/b.rs::LocalTrait#trait",
        ] {
            next_removed.nodes.remove(k);
        }
        next_removed.edges.retain(|e| {
            e.provenance.site_file != "rs/src/b.rs" && !e.dst.starts_with("rs/src/b.rs::")
        });
        next_removed.dependencies.forward_deps.remove("rs/src/b.rs");
        for deps in next_removed.dependencies.forward_deps.values_mut() {
            deps.remove("rs/src/b.rs");
        }
        next_removed.dependencies.rebuild_from_forward();
        let mut rep_rem_iso = IncrementalUpdateReport::default();
        rep_rem_iso.removed_files.insert("rs/src/b.rs".to_string());
        rep_rem_iso.unchanged_reused_files.insert("rs/src/a.rs".to_string());
        rep_rem_iso.unchanged_reused_files.insert("rs/src/c.rs".to_string());
        rep_rem_iso.unchanged_reused_files.insert("rs/src/lib.rs".to_string());
        let mut ws_rem_err = ws_with_b_graph.clone();
        let mut out_rem_err = FastDeltaOutcome::Committed;
        let err_rem = stage_and_verify_single_partition_delta(
            &mut ws_rem_err,
            "rs",
            &next_removed,
            &rep_rem_iso,
            &[],
            |_| {
                Err(IrInvariantError::DanglingEdgeSource {
                    src: "reject_rem".to_string(),
                })
            },
            &mut out_rem_err,
        )
        .unwrap_err();
        assert!(matches!(err_rem, IrInvariantError::DanglingEdgeSource { .. }));
        assert_eq!(out_rem_err, FastDeltaOutcome::NotAttempted);
        assert_eq!(ws_rem_err, ws_with_b_graph);

        let mut ws_rem_ok = ws_with_b_graph;
        let mut out_rem_ok = FastDeltaOutcome::Committed;
        stage_and_verify_single_partition_delta(
            &mut ws_rem_ok,
            "rs",
            &next_removed,
            &rep_rem_iso,
            &[],
            |_| Ok(()),
            &mut out_rem_ok,
        )
        .expect("removal fallback succeeds");
        assert_eq!(out_rem_ok, FastDeltaOutcome::NotAttempted);
        assert_eq!(ws_rem_ok, merge_graph_irs(&[("rs", &next_removed)]).unwrap());
    }

    #[test]
    fn ws1_partition_owned_waiter_canonicalization_and_disjointness() {
        let mut py_g = GraphIr::default();
        let py_sum = FileIrSummary {
            rel_path: "a.py".to_string(),
            module_name: "a".to_string(),
            content_blake3: "aa".to_string(),
            body_fp: "bb".to_string(),
            resolution_fp: "cc".to_string(),
            resolution_completeness: crate::ir::IrResolutionCompleteness::Complete,
            has_wildcard_import: false,
            parse_error_count: 0,
            capability: crate::FileCapability {
                language: "python".to_string(),
                analysis_tier: 1,
                parse_status: "ok".to_string(),
                symbol_resolution: "complete".to_string(),
                call_graph: "complete".to_string(),
                unresolved_references: 0,
            },
        };
        py_g.files.insert("a.py".to_string(), py_sum);
        py_g.dependencies
            .unresolved_module_waiters
            .insert("pkg.missing".to_string(), ["a.py".to_string()].into_iter().collect());
        // Even if a Python module literally starts with `tsjs:`, partition-owned canonicalization namespaces it under `py:`
        py_g.dependencies
            .unresolved_module_waiters
            .insert("tsjs:spoof".to_string(), ["a.py".to_string()].into_iter().collect());

        let mut ts_g = GraphIr::default();
        ts_g.files.insert(
            "b.ts".to_string(),
            FileIrSummary {
                rel_path: "b.ts".to_string(),
                module_name: "b".to_string(),
                content_blake3: "dd".to_string(),
                body_fp: "ee".to_string(),
                resolution_fp: "ff".to_string(),
                resolution_completeness: crate::ir::IrResolutionCompleteness::Complete,
                has_wildcard_import: false,
                parse_error_count: 0,
                capability: crate::FileCapability {
                    language: "typescript".to_string(),
                    analysis_tier: 1,
                    parse_status: "ok".to_string(),
                    symbol_resolution: "complete".to_string(),
                    call_graph: "complete".to_string(),
                    unresolved_references: 0,
                },
            },
        );
        ts_g.dependencies
            .unresolved_module_waiters
            .insert("tsjs:./ghost".to_string(), ["b.ts".to_string()].into_iter().collect());

        let merged = merge_graph_irs(&[("py", &py_g), ("tsjs", &ts_g)]).unwrap();
        assert!(merged
            .dependencies
            .unresolved_module_waiters
            .contains_key("py:pkg.missing"));
        assert!(merged
            .dependencies
            .unresolved_module_waiters
            .contains_key("py:tsjs:spoof"));
        assert!(merged
            .dependencies
            .unresolved_module_waiters
            .contains_key("tsjs:./ghost"));

        // Delta staging produces identical waiter keys
        let mut delta_ws = merged.clone();
        let mut rep = IncrementalUpdateReport::default();
        rep.reparsed_files.insert("a.py".to_string());
        rep.reresolved_files.insert("a.py".to_string());
        let mut outcome = FastDeltaOutcome::NotAttempted;
        stage_and_verify_single_partition_delta(
            &mut delta_ws,
            "py",
            &py_g,
            &rep,
            &[("tsjs", &ts_g)],
            |_| Ok(()),
            &mut outcome,
        )
        .unwrap();
        assert_eq!(outcome, FastDeltaOutcome::Committed);
        assert_eq!(delta_ws, merged);
    }

    #[test]
    fn ws1_warm_cache_hydration_fast_delta_and_rollback() {
        let mut srcs = BTreeMap::new();
        srcs.insert("py/a.py".to_string(), b"def p():\n    return 1\n".to_vec());
        srcs.insert(
            "ts/app.ts".to_string(),
            b"export function go(): number { return 1; }\n".to_vec(),
        );
        srcs.insert(
            "rs/src/lib.rs".to_string(),
            b"pub fn r() -> i32 { 1 }\n".to_vec(),
        );
        let ws_cold = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new())
            .expect("cold build");
        let exported = ws_cold.export_cache_snapshot().expect("export");
        let hydrated: Vec<crate::ir_cache::HydratedPartitionFile> = exported
            .into_iter()
            .map(|ef| crate::ir_cache::HydratedPartitionFile {
                rel_path: ef.rel_path,
                partition: ef.partition.to_string(),
                content_blake3: ef.content_blake3,
                body_fp: ef.body_fp,
                file_resolution_fp: ef.file_resolution_fp,
                resolution_fp: ef.resolution_fp,
                resolution_completeness: ef.resolution_completeness.to_string(),
                parse_status: ef.parse_status,
                parse_error_count: ef.parse_error_count,
                has_wildcard_import: ef.has_wildcard_import,
                parsed_payload: ef.parsed_payload,
                resolved_payload: ef.resolved_payload,
                expected_file_deps: ef.forward_file_deps,
                expected_waiter_keys: ef.unresolved_waiter_keys,
            })
            .collect();

        let mut ws_warm = WorkspaceGraphBuilder::from_hydrated_snapshot(
            &hydrated,
            &BTreeMap::new(),
            16 * 1024 * 1024,
            128 * 1024 * 1024,
        )
        .expect("hydrate");
        assert_eq!(ws_warm.graph(), ws_cold.graph());

        let snap_warm = ws_warm.graph().clone();
        let mut upd_fail = BTreeMap::new();
        upd_fail.insert(
            "ts/app.ts".to_string(),
            b"export function go(): number { return 2; }\n".to_vec(),
        );
        let err = ws_warm
            .apply_changes_with_post_check(
                &upd_fail,
                &BTreeSet::new(),
                &BTreeMap::new(),
                &BTreeSet::new(),
                |_| {
                    Err(IrInvariantError::DanglingEdgeSource {
                        src: "warm_abort".to_string(),
                    })
                },
            )
            .unwrap_err();
        assert!(matches!(err, IrInvariantError::DanglingEdgeSource { .. }));
        assert_eq!(
            ws_warm.last_apply_fast_delta_outcome(),
            FastDeltaOutcome::PostCheckRollback
        );
        assert_eq!(ws_warm.graph(), &snap_warm);

        srcs.extend(upd_fail.clone());
        ws_warm
            .apply_changes(
                &upd_fail,
                &BTreeSet::new(),
                &BTreeMap::new(),
                &BTreeSet::new(),
            )
            .unwrap();
        assert_eq!(
            ws_warm.last_apply_fast_delta_outcome(),
            FastDeltaOutcome::Committed
        );
        assert_eq!(
            ws_warm.graph(),
            WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new())
                .unwrap()
                .graph()
        );
    }
}
