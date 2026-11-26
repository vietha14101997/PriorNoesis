use crate::ir::{
    FileInvalidationRecord, GraphIr, IncrementalUpdateReport, InvalidationReason, IrInvariantError,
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

impl WorkspaceGraphBuilder {
    pub fn graph(&self) -> &GraphIr {
        &self.graph
    }

    pub fn into_graph(self) -> GraphIr {
        self.graph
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
        let mut combined = IncrementalUpdateReport::default();
        let mut next_manifests = self.manifests.clone();

        let mut ts_upd_manifests = BTreeMap::new();
        let mut ts_rem_manifests = BTreeSet::new();
        let mut rs_upd_manifests = BTreeMap::new();
        let mut rs_rem_manifests = BTreeSet::new();
        let mut ts_manifest_changed = false;
        let mut rs_manifest_changed = false;

        for raw_p in removed_manifests {
            let p = normalize_ws_rel_path(raw_p);
            if next_manifests.remove(&p).is_some() {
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
            let changed = next_manifests.get(&p) != Some(bytes);
            if is_rust_manifest(&p) {
                next_manifests.insert(p.clone(), bytes.clone());
                if changed {
                    rs_manifest_changed = true;
                    rs_upd_manifests.insert(p, bytes.clone());
                }
            } else if is_ts_js_manifest(&p) {
                next_manifests.insert(p.clone(), bytes.clone());
                if changed {
                    ts_manifest_changed = true;
                    ts_upd_manifests.insert(p, bytes.clone());
                }
            }
        }

        #[cfg(feature = "lang-python")]
        let mut next_py = self.py_builder.clone();
        #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
        let mut next_ts_js = self.ts_js_builder.clone();
        #[cfg(feature = "lang-rust")]
        let mut next_rust = self.rust_builder.clone();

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
        if !py_upd.is_empty() || !py_rem.is_empty() {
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
        } else if let Some(ref b) = next_py {
            let n = b.graph().files.len() as u64;
            combined.parse_reused_file_count += n;
            combined.fully_reused_file_count += n;
            combined
                .unchanged_reused_files
                .extend(b.graph().files.keys().cloned());
        }

        #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
        {
            let ts_has_enabled_upd = ts_upd.keys().any(|k| {
                TsJsDialect::from_rel_path(k)
                    .and_then(|d| d.tree_sitter_language())
                    .is_some()
            });
            if ts_has_enabled_upd || !ts_rem.is_empty() || ts_manifest_changed {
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
                    let ts_manifests = project_ts_js_manifests(&next_manifests);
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
            } else if let Some(ref b) = next_ts_js {
                let n = b.graph().files.len() as u64;
                combined.parse_reused_file_count += n;
                combined.fully_reused_file_count += n;
                combined
                    .unchanged_reused_files
                    .extend(b.graph().files.keys().cloned());
            }
        }

        #[cfg(feature = "lang-rust")]
        if !rs_upd.is_empty() || !rs_rem.is_empty() || rs_manifest_changed {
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
                let rs_manifests = project_rust_manifests(&next_manifests);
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
        } else if let Some(ref b) = next_rust {
            let n = b.graph().files.len() as u64;
            combined.parse_reused_file_count += n;
            combined.fully_reused_file_count += n;
            combined
                .unchanged_reused_files
                .extend(b.graph().files.keys().cloned());
        }

        let mut parts: Vec<(&str, &GraphIr)> = Vec::new();
        #[cfg(feature = "lang-python")]
        if let Some(ref b) = next_py {
            parts.push(("py", b.graph()));
        }
        #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
        if let Some(ref b) = next_ts_js {
            parts.push(("tsjs", b.graph()));
        }
        #[cfg(feature = "lang-rust")]
        if let Some(ref b) = next_rust {
            parts.push(("rs", b.graph()));
        }

        let merged = merge_graph_irs(&parts)?;
        post_merge_check(&merged)?;

        // Commit transactionally ONLY after merge + validate_invariants() + post_merge_check succeed
        self.graph = merged;
        self.manifests = next_manifests;
        #[cfg(feature = "lang-python")]
        {
            self.py_builder = next_py;
        }
        #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
        {
            self.ts_js_builder = next_ts_js;
        }
        #[cfg(feature = "lang-rust")]
        {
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
