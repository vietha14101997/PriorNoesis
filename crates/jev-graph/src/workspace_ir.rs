use crate::ir::{GraphIr, IncrementalUpdateReport, IrInvariantError};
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

#[derive(Debug, Clone)]
pub struct WorkspaceGraphBuilder {
    graph: GraphIr,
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
        let mut py_sources = BTreeMap::new();
        let mut ts_js_sources = BTreeMap::new();
        let mut rust_sources = BTreeMap::new();

        for (rel, bytes) in sources {
            if rel.ends_with(".py") || rel.ends_with(".pyi") {
                py_sources.insert(rel.clone(), bytes.clone());
            } else if rel.ends_with(".rs") {
                rust_sources.insert(rel.clone(), bytes.clone());
            } else {
                ts_js_sources.insert(rel.clone(), bytes.clone());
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
                Some(TsJsGraphBuilder::build_full_from_map_with_manifests(
                    &ts_js_sources,
                    manifests,
                )?)
            } else {
                None
            }
        };

        #[cfg(feature = "lang-rust")]
        let rust_builder = if rust_sources.is_empty() {
            None
        } else {
            Some(RustGraphBuilder::build_full_from_map_with_manifests(
                &rust_sources,
                manifests,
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

        let _ = (manifests, &py_sources, &ts_js_sources, &rust_sources);
        let graph = merge_graph_irs(&parts)?;
        Ok(Self {
            graph,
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
        let mut combined = IncrementalUpdateReport::default();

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

        for (k, v) in updated_sources {
            if k.ends_with(".py") || k.ends_with(".pyi") {
                py_upd.insert(k.clone(), v.clone());
            } else if k.ends_with(".rs") {
                rs_upd.insert(k.clone(), v.clone());
            } else {
                ts_upd.insert(k.clone(), v.clone());
            }
        }
        for k in removed_sources {
            if k.ends_with(".py") || k.ends_with(".pyi") {
                py_rem.insert(k.clone());
            } else if k.ends_with(".rs") {
                rs_rem.insert(k.clone());
            } else {
                ts_rem.insert(k.clone());
            }
        }

        #[cfg(feature = "lang-python")]
        if !py_upd.is_empty() || !py_rem.is_empty() {
            if let Some(ref mut b) = next_py {
                let r = b.apply_changes(&py_upd, &py_rem)?;
                combined.reparsed_files.extend(r.reparsed_files);
                combined.reresolved_files.extend(r.reresolved_files);
                combined.removed_files.extend(r.removed_files);
                combined.unchanged_reused_files.extend(r.unchanged_reused_files);
                combined.invalidations.extend(r.invalidations);
                combined.conservative_fallback_triggered |= r.conservative_fallback_triggered;
            } else if !py_upd.is_empty() {
                next_py = Some(PythonGraphBuilder::build_full_from_map(&py_upd)?);
            }
        }

        #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
        if !ts_upd.is_empty()
            || !ts_rem.is_empty()
            || updated_manifests
                .keys()
                .any(|k| !k.ends_with("Cargo.toml"))
            || removed_manifests
                .iter()
                .any(|k| !k.ends_with("Cargo.toml"))
        {
            if let Some(ref mut b) = next_ts_js {
                let r = b.apply_changes(&ts_upd, &ts_rem, updated_manifests, removed_manifests)?;
                combined.reparsed_files.extend(r.reparsed_files);
                combined.reresolved_files.extend(r.reresolved_files);
                combined.removed_files.extend(r.removed_files);
                combined.unchanged_reused_files.extend(r.unchanged_reused_files);
                combined.invalidations.extend(r.invalidations);
                combined.conservative_fallback_triggered |= r.conservative_fallback_triggered;
            } else if !ts_upd.is_empty() {
                next_ts_js = Some(TsJsGraphBuilder::build_full_from_map_with_manifests(
                    &ts_upd,
                    updated_manifests,
                )?);
            }
        }

        #[cfg(feature = "lang-rust")]
        if !rs_upd.is_empty()
            || !rs_rem.is_empty()
            || updated_manifests.keys().any(|k| k.ends_with("Cargo.toml"))
            || removed_manifests.iter().any(|k| k.ends_with("Cargo.toml"))
        {
            if let Some(ref mut b) = next_rust {
                let r = b.apply_changes(&rs_upd, &rs_rem, updated_manifests, removed_manifests)?;
                combined.reparsed_files.extend(r.reparsed_files);
                combined.reresolved_files.extend(r.reresolved_files);
                combined.removed_files.extend(r.removed_files);
                combined.unchanged_reused_files.extend(r.unchanged_reused_files);
                combined.invalidations.extend(r.invalidations);
                combined.conservative_fallback_triggered |= r.conservative_fallback_triggered;
            } else if !rs_upd.is_empty() {
                next_rust = Some(RustGraphBuilder::build_full_from_map_with_manifests(
                    &rs_upd,
                    updated_manifests,
                )?);
            }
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

        // Commit transactionally ONLY after validate_invariants() succeeds
        self.graph = merged;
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
        let _ = (&py_upd, &py_rem, &ts_upd, &ts_rem, &rs_upd, &rs_rem);
        Ok(combined)
    }
}
