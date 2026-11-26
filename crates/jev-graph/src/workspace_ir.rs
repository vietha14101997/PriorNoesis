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
    last_apply_used_fast_delta: bool,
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
            let namespaced = if k.starts_with("py:") || k.starts_with("tsjs:") || k.starts_with("rs:") {
                k.clone()
            } else {
                format!("{ns}:{k}")
            };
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

struct GraphDeltaUndoLog {
    touched: BTreeSet<String>,
    old_files: BTreeMap<String, FileIrSummary>,
    old_nodes: BTreeMap<String, IrNode>,
    old_edges: Vec<IrEdge>,
    old_forward_deps: BTreeMap<String, BTreeSet<String>>,
    old_unresolved_refs: Vec<UnresolvedReference>,
    old_waiters: BTreeMap<String, BTreeSet<String>>,
    touched_waiter_keys: BTreeSet<String>,
}

impl GraphDeltaUndoLog {
    fn rollback(self, graph: &mut GraphIr) {
        let mut edges_to_remove: Vec<IrEdge> = Vec::new();
        for f in &self.touched {
            graph.files.remove(f);
            let prefix = format!("{f}::");
            let keys_to_remove: Vec<String> = graph
                .nodes
                .range(prefix.clone()..)
                .take_while(|(k, _)| k.starts_with(&prefix))
                .map(|(k, _)| k.clone())
                .collect();
            for k in keys_to_remove {
                graph.nodes.remove(&k);
            }
            let low = edge_range_lower(&prefix);
            for e in graph.edges.range(low..) {
                if !e.src.starts_with(&prefix) {
                    break;
                }
                edges_to_remove.push(e.clone());
            }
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
        for e in edges_to_remove {
            graph.edges.remove(&e);
        }
        if !graph.unresolved_references.is_empty() {
            graph
                .unresolved_references
                .retain(|u| !self.touched.contains(&u.file));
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
) -> GraphDeltaUndoLog {
    let mut undo = GraphDeltaUndoLog {
        touched: touched.clone(),
        old_files: BTreeMap::new(),
        old_nodes: BTreeMap::new(),
        old_edges: Vec::new(),
        old_forward_deps: BTreeMap::new(),
        old_unresolved_refs: Vec::new(),
        old_waiters: BTreeMap::new(),
        touched_waiter_keys: BTreeSet::new(),
    };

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
            .keys()
            .filter(|k| k.starts_with(&ns_prefix))
            .cloned()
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
            graph.files.insert(f.clone(), summary.clone());
        }
        let prefix = format!("{f}::");
        for (k, node) in part
            .nodes
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
        {
            graph.nodes.insert(k.clone(), node.clone());
        }
        let low = edge_range_lower(&prefix);
        for e in part.edges.range(low..) {
            if !e.src.starts_with(&prefix) {
                break;
            }
            graph.edges.insert(e.clone());
        }
        if let Some(new_fwd) = part.dependencies.forward_deps.get(f) {
            graph
                .dependencies
                .forward_deps
                .insert(f.clone(), new_fwd.clone());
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

    if !part.unresolved_references.is_empty() {
        for u in &part.unresolved_references {
            if touched.contains(&u.file) {
                graph.unresolved_references.insert(u.clone());
            }
        }
    }
    if !part.dependencies.unresolved_module_waiters.is_empty() {
        for (k, waiters) in &part.dependencies.unresolved_module_waiters {
            let namespaced =
                if k.starts_with("py:") || k.starts_with("tsjs:") || k.starts_with("rs:") {
                    k.clone()
                } else {
                    format!("{ns}:{k}")
                };
            for w in waiters {
                if touched.contains(w) {
                    if undo.touched_waiter_keys.insert(namespaced.clone()) {
                        if let Some(existing) = graph.dependencies.unresolved_module_waiters.get(&namespaced) {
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

    undo
}

fn validate_touched_slice_invariants(graph: &GraphIr, touched: &BTreeSet<String>) -> bool {
    for f in touched {
        if let Some(summary) = graph.files.get(f) {
            if summary.rel_path != *f {
                return false;
            }
        } else if graph.dependencies.reverse_deps.contains_key(f) {
            return false;
        }
        let prefix = format!("{f}::");
        let low = edge_range_lower(&prefix);
        for e in graph.edges.range(low..) {
            if !e.src.starts_with(&prefix) {
                break;
            }
            if !graph.nodes.contains_key(&e.src) || !graph.nodes.contains_key(&e.dst) {
                return false;
            }
        }
        if let Some(fwd) = graph.dependencies.forward_deps.get(f) {
            if !graph.files.contains_key(f) {
                return false;
            }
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
    }
    for u in &graph.unresolved_references {
        if touched.contains(&u.file) && !graph.files.contains_key(&u.file) {
            return false;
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
    used_fast_delta: &mut bool,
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

    if !next_part.files.is_empty()
        && !report.conservative_fallback_triggered
        && touched.len() <= 32
    {
        let undo = stage_partition_delta_with_undo(ws_graph, ns, next_part, &touched);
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

        if sums_match && validate_touched_slice_invariants(ws_graph, &touched) {
            if let Err(err) = post_merge_check(ws_graph) {
                undo.rollback(ws_graph);
                return Err(err);
            }
            *used_fast_delta = true;
            return Ok(());
        }
        undo.rollback(ws_graph);
    }

    let merged = merge_graph_irs(&all_parts)?;
    post_merge_check(&merged)?;
    *ws_graph = merged;
    *used_fast_delta = false;
    Ok(())
}

impl WorkspaceGraphBuilder {
    pub fn graph(&self) -> &GraphIr {
        &self.graph
    }

    pub fn into_graph(self) -> GraphIr {
        self.graph
    }

    #[doc(hidden)]
    pub fn last_apply_used_fast_delta(&self) -> bool {
        self.last_apply_used_fast_delta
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
            last_apply_used_fast_delta: false,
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
        self.last_apply_used_fast_delta = false;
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
            let mut used_fast_delta = false;
            let mut single_report = IncrementalUpdateReport::default();
            let ws_graph = &mut self.graph;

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
                            &mut used_fast_delta,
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
                                    &mut used_fast_delta,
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
                                    &mut used_fast_delta,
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
                                    &mut used_fast_delta,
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
                                    &mut used_fast_delta,
                                )
                            },
                        )?;
                        target_empty = b.graph().files.is_empty();
                        single_report = r;
                    }
                }
            }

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
            self.last_apply_used_fast_delta = used_fast_delta;
            return Ok(combined);
        }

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
            last_apply_used_fast_delta: false,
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
}
