use crate::{Confidence, FileCapability, RelationKind};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeIdentityKind {
    Module,
    Symbol,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IrIdentityStability {
    DurableCanonical,
    SnapshotOrdinalOnly,
}

#[cfg(feature = "lang-python")]
impl From<crate::python::IdentityStability> for IrIdentityStability {
    fn from(value: crate::python::IdentityStability) -> Self {
        match value {
            crate::python::IdentityStability::DurableCanonical => Self::DurableCanonical,
            crate::python::IdentityStability::SnapshotOrdinalOnly => Self::SnapshotOrdinalOnly,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IrResolutionCompleteness {
    ConservativeApproximate,
    Complete,
}

#[cfg(feature = "lang-python")]
impl From<crate::python::ResolutionMetadataCompleteness> for IrResolutionCompleteness {
    fn from(value: crate::python::ResolutionMetadataCompleteness) -> Self {
        match value {
            crate::python::ResolutionMetadataCompleteness::ConservativeApproximate => {
                Self::ConservativeApproximate
            }
            crate::python::ResolutionMetadataCompleteness::Complete => Self::Complete,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GoFileOwnershipMeta {
    pub declared_package: String,
    pub is_test_file: bool,
    pub has_build_constraint: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg(any(test, feature = "compact-test-support"))]
pub struct IrNode {
    pub canonical_key: String,
    pub file_path: String,
    pub module_name: String,
    pub container: Option<String>,
    pub name: String,
    pub qualified_name: String,
    pub kind: String,
    pub start_line: u32,
    pub end_line: u32,
    pub identity_kind: NodeIdentityKind,
    pub identity_stability: IrIdentityStability,
    pub has_parse_error: bool,
    pub ast_v2_fp: Option<String>,
    pub resolution_fp: String,
    pub docstring: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeProvenanceKind {
    // Extracted (direct syntactic / lexical / explicit import)
    ExplicitImportModule,
    ExplicitFromImportSymbol,
    RelativeImportModule,
    RelativeFromImportSymbol,
    LexicalDirectCall,
    ImportedDirectCall,
    ModuleQualifiedCall,
    SelfDirectMethodCall,
    ExplicitClassBase,
    LexicalSymbolReference,
    ImportedSymbolReference,
    DecoratorReference,
    TypeAnnotationReference,
    DocstringRationale,

    // Inferred (static inference — never promoted to Extracted)
    ReExportChainImport,
    WildcardImportResolution,
    ConstructorBindingMethodDispatch,
    TypeAnnotationMethodDispatch,
    ReturnTypeMethodDispatch,
    InferredReturnCalleeMethodDispatch,
    InheritedMethodDispatch,
    SuperMethodDispatch,
    LocalCallableAlias,
    OverloadImplementationDispatch,

    // Phase 2A.5 TS/JS & Rust Extracted
    EsNamedImport,
    EsDefaultImport,
    EsNamespaceImport,
    EsSideEffectImport,
    CommonJsStaticRequire,
    TypeOnlyImport,
    ImplementsInterface,
    InterfaceExtends,
    RustModDeclaration,
    RustUseImport,
    RustTraitImpl,
    RustPathCall,

    // Phase 2A.5 TS/JS & Rust Inferred
    TsJsReExportChain,
    TsJsWildcardImport,
    RustPubUseReExport,
    RustGlobUseImport,
    RustTraitMethodDispatch,
    RustTraitInterfaceDispatch,
    RustMacroArgumentCall,
}

impl EdgeProvenanceKind {
    pub const fn expected_confidence(self) -> Confidence {
        match self {
            Self::ExplicitImportModule
            | Self::ExplicitFromImportSymbol
            | Self::RelativeImportModule
            | Self::RelativeFromImportSymbol
            | Self::LexicalDirectCall
            | Self::ImportedDirectCall
            | Self::ModuleQualifiedCall
            | Self::SelfDirectMethodCall
            | Self::ExplicitClassBase
            | Self::LexicalSymbolReference
            | Self::ImportedSymbolReference
            | Self::DecoratorReference
            | Self::TypeAnnotationReference
            | Self::DocstringRationale
            | Self::EsNamedImport
            | Self::EsDefaultImport
            | Self::EsNamespaceImport
            | Self::EsSideEffectImport
            | Self::CommonJsStaticRequire
            | Self::TypeOnlyImport
            | Self::ImplementsInterface
            | Self::InterfaceExtends
            | Self::RustModDeclaration
            | Self::RustUseImport
            | Self::RustTraitImpl
            | Self::RustPathCall => Confidence::Extracted,

            Self::ReExportChainImport
            | Self::WildcardImportResolution
            | Self::ConstructorBindingMethodDispatch
            | Self::TypeAnnotationMethodDispatch
            | Self::ReturnTypeMethodDispatch
            | Self::InferredReturnCalleeMethodDispatch
            | Self::InheritedMethodDispatch
            | Self::SuperMethodDispatch
            | Self::LocalCallableAlias
            | Self::OverloadImplementationDispatch
            | Self::TsJsReExportChain
            | Self::TsJsWildcardImport
            | Self::RustPubUseReExport
            | Self::RustGlobUseImport
            | Self::RustTraitMethodDispatch
            | Self::RustTraitInterfaceDispatch
            | Self::RustMacroArgumentCall => Confidence::Inferred,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EdgeProvenance {
    pub kind: EdgeProvenanceKind,
    pub site_file: String,
    pub site_line: u32,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg(any(test, feature = "compact-test-support"))]
pub struct IrEdge {
    pub src: String,
    pub dst: String,
    pub relation: RelationKind,
    pub confidence: Confidence,
    pub provenance: EdgeProvenance,
}

#[cfg(any(test, feature = "compact-test-support"))]
impl IrEdge {
    pub fn new(
        src: impl Into<String>,
        dst: impl Into<String>,
        relation: RelationKind,
        kind: EdgeProvenanceKind,
        site_file: impl Into<String>,
        site_line: u32,
        evidence: Vec<String>,
    ) -> Self {
        Self {
            src: src.into(),
            dst: dst.into(),
            relation,
            confidence: kind.expected_confidence(),
            provenance: EdgeProvenance {
                kind,
                site_file: site_file.into(),
                site_line,
                evidence,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnresolvedRefKind {
    Import,
    Call,
    Inheritance,
    Reference,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnresolvedRefReason {
    ExternalOrMissingModule,
    SymbolNotFoundInModule,
    UnboundName,
    DynamicReceiver,
    DynamicCallee,
    AmbiguousTarget { candidates: Vec<String> },
    SnapshotOrdinalOnlyTarget { candidates: Vec<String> },
    ParseErrorInSite,
    WildcardSourceUnavailable,
    ReExportCycle,
    DynamicImportOrRequire,
    UnsupportedBuildConfig { detail: String },
    MacroOrCfgUnsupported,
    UnrepresentableSymbolName,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct UnresolvedReference {
    pub file: String,
    pub enclosing_symbol: Option<String>,
    pub line: u32,
    pub kind: UnresolvedRefKind,
    pub raw_target: String,
    pub reason: UnresolvedRefReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIrSummary {
    pub rel_path: String,
    pub module_name: String,
    pub content_blake3: String,
    pub body_fp: String,
    pub resolution_fp: String,
    pub resolution_completeness: IrResolutionCompleteness,
    pub has_wildcard_import: bool,
    pub parse_error_count: u32,
    pub capability: FileCapability,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReverseDependencyIndex {
    pub forward_deps: BTreeMap<String, BTreeSet<String>>,
    pub reverse_deps: BTreeMap<String, BTreeSet<String>>,
    pub unresolved_module_waiters: BTreeMap<String, BTreeSet<String>>,
}

impl ReverseDependencyIndex {
    pub fn rebuild_from_forward(&mut self) {
        self.reverse_deps.clear();
        for (file, deps) in &self.forward_deps {
            for dep in deps {
                if dep != file {
                    self.reverse_deps
                        .entry(dep.clone())
                        .or_default()
                        .insert(file.clone());
                }
            }
        }
    }

    pub fn direct_dependents(&self, rel_path: &str) -> BTreeSet<String> {
        self.reverse_deps.get(rel_path).cloned().unwrap_or_default()
    }

    pub fn direct_dependencies(&self, rel_path: &str) -> BTreeSet<String> {
        self.forward_deps.get(rel_path).cloned().unwrap_or_default()
    }

    pub fn transitive_dependents(&self, rel_path: &str) -> BTreeSet<String> {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        for dep in self.direct_dependents(rel_path) {
            if dep != rel_path && visited.insert(dep.clone()) {
                queue.push_back(dep);
            }
        }
        while let Some(cur) = queue.pop_front() {
            if let Some(nexts) = self.reverse_deps.get(&cur) {
                for nxt in nexts {
                    if nxt != rel_path && visited.insert(nxt.clone()) {
                        queue.push_back(nxt.clone());
                    }
                }
            }
        }
        visited
    }

    pub fn waiters_for_modules(&self, module_names: &BTreeSet<String>) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for m in module_names {
            if let Some(waiters) = self.unresolved_module_waiters.get(m) {
                out.extend(waiters.iter().cloned());
            }
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvalidationReason {
    FileAdded,
    FileDeleted,
    FileContentChanged,
    ResolutionSurfaceChanged,
    ConservativeApproximateMetadata,
    ParseStatusChanged,
    WildcardImportPresent,
    MissingModuleAppeared,
    ModuleResolutionPrecedenceChanged,
    TransitiveReverseDependent,
    BuildManifestChanged,
    ProbedCandidateChanged,
    ClosureUnprovenFallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeOutcome {
    Positive,
    Negative,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProbedTarget {
    pub specifier: String,
    pub probed_rel_path: String,
    pub outcome: ProbeOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInvalidationRecord {
    pub file: String,
    pub reasons: BTreeSet<InvalidationReason>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncrementalUpdateReport {
    pub reparsed_files: BTreeSet<String>,
    pub reresolved_files: BTreeSet<String>,
    pub removed_files: BTreeSet<String>,
    pub unchanged_reused_files: BTreeSet<String>,
    pub invalidations: Vec<FileInvalidationRecord>,
    pub conservative_fallback_triggered: bool,
    #[serde(default)]
    pub parsed_file_count: u64,
    #[serde(default)]
    pub parse_reused_file_count: u64,
    #[serde(default)]
    pub resolved_file_count: u64,
    #[serde(default)]
    pub fully_reused_file_count: u64,
    #[serde(default)]
    pub parser_init_count: u64,
    #[serde(default)]
    pub parse_call_count: u64,
    #[serde(default)]
    pub partition_resolve_fallbacks: u64,
    #[serde(default)]
    pub partition_parse_fallbacks: u64,
}

impl IncrementalUpdateReport {
    pub fn merge_from(&mut self, other: IncrementalUpdateReport) {
        self.reparsed_files.extend(other.reparsed_files);
        self.reresolved_files.extend(other.reresolved_files);
        self.removed_files.extend(other.removed_files);
        self.unchanged_reused_files
            .extend(other.unchanged_reused_files);
        self.invalidations.extend(other.invalidations);
        self.conservative_fallback_triggered |= other.conservative_fallback_triggered;
        self.parsed_file_count += other.parsed_file_count;
        self.parse_reused_file_count += other.parse_reused_file_count;
        self.resolved_file_count += other.resolved_file_count;
        self.fully_reused_file_count += other.fully_reused_file_count;
        self.parser_init_count += other.parser_init_count;
        self.parse_call_count += other.parse_call_count;
        self.partition_resolve_fallbacks += other.partition_resolve_fallbacks;
        self.partition_parse_fallbacks += other.partition_parse_fallbacks;
    }
}

#[allow(dead_code)]
pub(crate) fn hash_frame(h: &mut blake3::Hasher, tag: &[u8], data: &[u8]) {
    h.update(&(tag.len() as u32).to_le_bytes());
    h.update(tag);
    h.update(&(data.len() as u32).to_le_bytes());
    h.update(data);
}

#[allow(dead_code)]
pub(crate) fn framed_blake3_128_pair(
    file_resolution_fp: &str,
    effective_manifest_fp: &str,
) -> String {
    let mut h = blake3::Hasher::new();
    hash_frame(&mut h, b"FRFP", file_resolution_fp.as_bytes());
    hash_frame(&mut h, b"EMFP", effective_manifest_fp.as_bytes());
    hex::encode(&h.finalize().as_bytes()[..16])
}

#[allow(dead_code)]
pub(crate) fn union_dependency_index(
    old_deps: &ReverseDependencyIndex,
    new_deps: &ReverseDependencyIndex,
) -> ReverseDependencyIndex {
    let mut u = ReverseDependencyIndex::default();
    for (k, v) in &old_deps.forward_deps {
        u.forward_deps
            .entry(k.clone())
            .or_default()
            .extend(v.iter().cloned());
    }
    for (k, v) in &new_deps.forward_deps {
        u.forward_deps
            .entry(k.clone())
            .or_default()
            .extend(v.iter().cloned());
    }
    u.rebuild_from_forward();
    u
}

#[allow(dead_code)]
pub(crate) fn verify_p1_ir_01_postcondition(
    old_deps: &ReverseDependencyIndex,
    new_deps: &ReverseDependencyIndex,
    approx_changed_files: &BTreeSet<String>,
    surviving_files: &BTreeSet<String>,
    report: &IncrementalUpdateReport,
) -> Result<(), IrInvariantError> {
    if !approx_changed_files.is_empty() && !report.conservative_fallback_triggered {
        let first = approx_changed_files.iter().next().cloned().unwrap_or_default();
        return Err(IrInvariantError::ConservativeInvalidationViolated {
            changed_file: first.clone(),
            missed_dependent: first,
        });
    }
    if approx_changed_files.is_empty() {
        return Ok(());
    }
    let union_deps = union_dependency_index(old_deps, new_deps);
    for changed in approx_changed_files {
        for dep in union_deps.transitive_dependents(changed) {
            if surviving_files.contains(&dep) && !report.reresolved_files.contains(&dep) {
                return Err(IrInvariantError::ConservativeInvalidationViolated {
                    changed_file: changed.clone(),
                    missed_dependent: dep,
                });
            }
        }
    }
    Ok(())
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IrInvariantError {
    #[error("dangling edge source node: {src}")]
    DanglingEdgeSource { src: String },
    #[error("dangling edge target node: {dst}")]
    DanglingEdgeTarget { dst: String },
    #[error("edge {src} -> {dst} confidence {actual:?} mismatches provenance {provenance:?} (expected {expected:?})")]
    ConfidenceProvenanceMismatch {
        src: String,
        dst: String,
        actual: Confidence,
        expected: Confidence,
        provenance: EdgeProvenanceKind,
    },
    #[error("extracted edge {src} -> {dst} targets SnapshotOrdinalOnly node")]
    ExtractedEdgeToOrdinalTarget { src: String, dst: String },
    #[error("reverse dependency mismatch between '{file}' and '{target}'")]
    ReverseDepMismatch { file: String, target: String },
    #[error("unresolved reference count mismatch for '{file}': capability={capability_count}, actual={actual_count}")]
    UnresolvedCountMismatch {
        file: String,
        capability_count: u32,
        actual_count: usize,
    },
    #[error("P1-IR-01 conservative invalidation violated: '{changed_file}' missed reverse dependent '{missed_dependent}'")]
    ConservativeInvalidationViolated {
        changed_file: String,
        missed_dependent: String,
    },
    #[error("node map key '{map_key}' != node.canonical_key '{node_key}'")]
    NodeKeyMismatch { map_key: String, node_key: String },
    #[error("node '{canonical_key}' references missing file '{file_path}'")]
    NodeFileMissing {
        canonical_key: String,
        file_path: String,
    },
    #[error("node '{canonical_key}' has invalid line range {start_line}..={end_line}")]
    InvalidLineRange {
        canonical_key: String,
        start_line: u32,
        end_line: u32,
    },
    #[error("node '{canonical_key}' does not have '{file_path}::' prefix")]
    NodeKeyFilePrefixMismatch {
        canonical_key: String,
        file_path: String,
    },
    #[error("edge {src} -> {dst} provenance site_file '{site_file}' missing from files")]
    EdgeSiteFileMissing {
        src: String,
        dst: String,
        site_file: String,
    },
    #[error("unresolved reference '{raw_target}' references missing file '{file}'")]
    UnresolvedFileMissing { file: String, raw_target: String },
    #[error("dependency entry ('{file}' -> '{target}') references missing file")]
    DependencyFileMissing { file: String, target: String },
    #[error("unresolved module waiter '{waiter}' for '{module}' missing from files")]
    WaiterFileMissing { module: String, waiter: String },
    #[error("Go ownership metadata entry '{file}' references missing file")]
    OwnershipMetaFileMissing { file: String },
    #[error("Go ownership metadata entry '{file}' belongs to non-Go file (language='{language}')")]
    OwnershipMetaLanguageMismatch { file: String, language: String },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg(any(test, feature = "compact-test-support"))]
pub struct GraphIr {
    pub files: BTreeMap<String, FileIrSummary>,
    pub nodes: BTreeMap<String, Arc<IrNode>>,
    pub edges: BTreeSet<Arc<IrEdge>>,
    pub unresolved_references: BTreeSet<Arc<UnresolvedReference>>,
    pub dependencies: ReverseDependencyIndex,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub go_file_ownership_meta: BTreeMap<String, GoFileOwnershipMeta>,
}

#[cfg(any(test, feature = "compact-test-support"))]
impl GraphIr {
    pub fn node(&self, canonical_key: &str) -> Option<&IrNode> {
        self.nodes.get(canonical_key).map(AsRef::as_ref)
    }

    pub fn nodes_in_file(&self, rel_path: &str) -> Vec<&IrNode> {
        self.nodes
            .values()
            .filter(|n| n.file_path == rel_path)
            .map(AsRef::as_ref)
            .collect()
    }

    pub fn outgoing_edges(&self, src_key: &str) -> Vec<&IrEdge> {
        self.edges
            .iter()
            .filter(|e| e.src == src_key)
            .map(AsRef::as_ref)
            .collect()
    }

    pub fn incoming_edges(&self, dst_key: &str) -> Vec<&IrEdge> {
        self.edges
            .iter()
            .filter(|e| e.dst == dst_key)
            .map(AsRef::as_ref)
            .collect()
    }

    pub fn edges_from_file(&self, rel_path: &str) -> Vec<&IrEdge> {
        self.edges
            .iter()
            .filter(|e| e.provenance.site_file == rel_path)
            .map(AsRef::as_ref)
            .collect()
    }

    pub fn unresolved_in_file(&self, rel_path: &str) -> Vec<&UnresolvedReference> {
        self.unresolved_references
            .iter()
            .filter(|u| u.file == rel_path)
            .map(AsRef::as_ref)
            .collect()
    }

    /// Verify all structural, epistemic confidence, ordinal-target, and reverse-dependency invariants.
    pub fn validate_invariants(&self) -> Result<(), IrInvariantError> {
        // Transient borrowed indexes: preserve exact validation semantics and error
        // precedence while avoiding repeated B-tree string-key comparisons.
        let mut node_index: std::collections::HashMap<&str, &IrNode> =
            std::collections::HashMap::with_capacity(self.nodes.len());
        for (k, n) in &self.nodes {
            node_index.insert(k.as_str(), n);
        }
        let mut file_index: std::collections::HashSet<&str> =
            std::collections::HashSet::with_capacity(self.files.len());
        for f in self.files.keys() {
            file_index.insert(f.as_str());
        }
        for edge in &self.edges {
            if !node_index.contains_key(edge.src.as_str()) {
                return Err(IrInvariantError::DanglingEdgeSource {
                    src: edge.src.clone(),
                });
            }
            let Some(&dst_node) = node_index.get(edge.dst.as_str()) else {
                return Err(IrInvariantError::DanglingEdgeTarget {
                    dst: edge.dst.clone(),
                });
            };
            let expected = edge.provenance.kind.expected_confidence();
            if edge.confidence != expected {
                return Err(IrInvariantError::ConfidenceProvenanceMismatch {
                    src: edge.src.clone(),
                    dst: edge.dst.clone(),
                    actual: edge.confidence,
                    expected,
                    provenance: edge.provenance.kind,
                });
            }
            if edge.confidence == Confidence::Extracted
                && dst_node.identity_stability == IrIdentityStability::SnapshotOrdinalOnly
            {
                return Err(IrInvariantError::ExtractedEdgeToOrdinalTarget {
                    src: edge.src.clone(),
                    dst: edge.dst.clone(),
                });
            }
        }

        for (file, deps) in &self.dependencies.forward_deps {
            for target in deps {
                if file == target {
                    return Err(IrInvariantError::ReverseDepMismatch {
                        file: file.clone(),
                        target: target.clone(),
                    });
                }
                let has_rev = self
                    .dependencies
                    .reverse_deps
                    .get(target)
                    .is_some_and(|revs| revs.contains(file));
                if !has_rev {
                    return Err(IrInvariantError::ReverseDepMismatch {
                        file: file.clone(),
                        target: target.clone(),
                    });
                }
            }
        }
        for (target, revs) in &self.dependencies.reverse_deps {
            for file in revs {
                let has_fwd = self
                    .dependencies
                    .forward_deps
                    .get(file)
                    .is_some_and(|deps| deps.contains(target));
                if !has_fwd {
                    return Err(IrInvariantError::ReverseDepMismatch {
                        file: file.clone(),
                        target: target.clone(),
                    });
                }
            }
        }

        let mut unresolved_counts: std::collections::BTreeMap<&str, usize> =
            std::collections::BTreeMap::new();
        for u in &self.unresolved_references {
            *unresolved_counts.entry(u.file.as_str()).or_insert(0) += 1;
        }
        for (rel_path, summary) in &self.files {
            let actual_count = unresolved_counts
                .get(rel_path.as_str())
                .copied()
                .unwrap_or(0);
            if summary.capability.unresolved_references as usize != actual_count {
                return Err(IrInvariantError::UnresolvedCountMismatch {
                    file: rel_path.clone(),
                    capability_count: summary.capability.unresolved_references,
                    actual_count,
                });
            }
        }

        for (map_key, node) in &self.nodes {
            if node.canonical_key != *map_key {
                return Err(IrInvariantError::NodeKeyMismatch {
                    map_key: map_key.clone(),
                    node_key: node.canonical_key.clone(),
                });
            }
            if !file_index.contains(node.file_path.as_str()) {
                return Err(IrInvariantError::NodeFileMissing {
                    canonical_key: node.canonical_key.clone(),
                    file_path: node.file_path.clone(),
                });
            }
            if node.start_line > node.end_line {
                return Err(IrInvariantError::InvalidLineRange {
                    canonical_key: node.canonical_key.clone(),
                    start_line: node.start_line,
                    end_line: node.end_line,
                });
            }
            // Allocation-free equivalent of starts_with(format!("{}::", file_path)).
            let has_prefix = node
                .canonical_key
                .strip_prefix(node.file_path.as_str())
                .is_some_and(|rest| rest.starts_with("::"));
            if !has_prefix {
                return Err(IrInvariantError::NodeKeyFilePrefixMismatch {
                    canonical_key: node.canonical_key.clone(),
                    file_path: node.file_path.clone(),
                });
            }
        }

        for edge in &self.edges {
            if !file_index.contains(edge.provenance.site_file.as_str()) {
                return Err(IrInvariantError::EdgeSiteFileMissing {
                    src: edge.src.clone(),
                    dst: edge.dst.clone(),
                    site_file: edge.provenance.site_file.clone(),
                });
            }
        }

        for u in &self.unresolved_references {
            if !file_index.contains(u.file.as_str()) {
                return Err(IrInvariantError::UnresolvedFileMissing {
                    file: u.file.clone(),
                    raw_target: u.raw_target.clone(),
                });
            }
        }

        for (file, deps) in &self.dependencies.forward_deps {
            if !file_index.contains(file.as_str()) {
                return Err(IrInvariantError::DependencyFileMissing {
                    file: file.clone(),
                    target: file.clone(),
                });
            }
            for dep in deps {
                if !file_index.contains(dep.as_str()) {
                    return Err(IrInvariantError::DependencyFileMissing {
                        file: file.clone(),
                        target: dep.clone(),
                    });
                }
            }
        }

        for (module, waiters) in &self.dependencies.unresolved_module_waiters {
            for waiter in waiters {
                if !file_index.contains(waiter.as_str()) {
                    return Err(IrInvariantError::WaiterFileMissing {
                        module: module.clone(),
                        waiter: waiter.clone(),
                    });
                }
            }
        }

        for file in self.go_file_ownership_meta.keys() {
            let Some(summary) = self.files.get(file) else {
                return Err(IrInvariantError::OwnershipMetaFileMissing { file: file.clone() });
            };
            if summary.capability.language != "go" {
                return Err(IrInvariantError::OwnershipMetaLanguageMismatch {
                    file: file.clone(),
                    language: summary.capability.language.clone(),
                });
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn p1_ir_01_postcondition_mixed_generation_b1_07_counterexample() {
        // B1_07: old_deps has q.ts -> p.ts -> y.ts; new_deps has y.ts -> x.ts.
        // Changing approx x.ts must require q.ts across the union of old_deps and new_deps.
        let mut old_deps = ReverseDependencyIndex::default();
        old_deps
            .forward_deps
            .insert("q.ts".to_string(), set(&["p.ts"]));
        old_deps
            .forward_deps
            .insert("p.ts".to_string(), set(&["y.ts"]));
        old_deps.rebuild_from_forward();

        let mut new_deps = ReverseDependencyIndex::default();
        new_deps
            .forward_deps
            .insert("y.ts".to_string(), set(&["x.ts"]));
        new_deps.rebuild_from_forward();

        let approx_changed = set(&["x.ts"]);
        let surviving = set(&["x.ts", "y.ts", "p.ts", "q.ts"]);

        let miss_q = IncrementalUpdateReport {
            conservative_fallback_triggered: true,
            reresolved_files: set(&["x.ts", "y.ts", "p.ts"]),
            ..Default::default()
        };
        assert_eq!(
            verify_p1_ir_01_postcondition(
                &old_deps,
                &new_deps,
                &approx_changed,
                &surviving,
                &miss_q
            ),
            Err(IrInvariantError::ConservativeInvalidationViolated {
                changed_file: "x.ts".to_string(),
                missed_dependent: "q.ts".to_string(),
            })
        );

        let miss_p_and_q = IncrementalUpdateReport {
            conservative_fallback_triggered: true,
            reresolved_files: set(&["x.ts", "y.ts"]),
            ..Default::default()
        };
        assert!(matches!(
            verify_p1_ir_01_postcondition(
                &old_deps,
                &new_deps,
                &approx_changed,
                &surviving,
                &miss_p_and_q
            ),
            Err(IrInvariantError::ConservativeInvalidationViolated {
                changed_file,
                missed_dependent,
            }) if changed_file == "x.ts" && (missed_dependent == "p.ts" || missed_dependent == "q.ts")
        ));

        let complete = IncrementalUpdateReport {
            conservative_fallback_triggered: true,
            reresolved_files: set(&["x.ts", "y.ts", "p.ts", "q.ts"]),
            ..Default::default()
        };
        assert_eq!(
            verify_p1_ir_01_postcondition(
                &old_deps,
                &new_deps,
                &approx_changed,
                &surviving,
                &complete
            ),
            Ok(())
        );

        // Reverse mixed-generation direction: old_deps has y.ts -> x.ts; new_deps has q.ts -> p.ts -> y.ts.
        assert_eq!(
            verify_p1_ir_01_postcondition(
                &new_deps,
                &old_deps,
                &approx_changed,
                &surviving,
                &miss_q
            ),
            Err(IrInvariantError::ConservativeInvalidationViolated {
                changed_file: "x.ts".to_string(),
                missed_dependent: "q.ts".to_string(),
            })
        );
        assert_eq!(
            verify_p1_ir_01_postcondition(
                &new_deps,
                &old_deps,
                &approx_changed,
                &surviving,
                &complete
            ),
            Ok(())
        );

        // Deleted/non-surviving dependent (q.ts omitted from surviving) is not required.
        let surviving_without_q = set(&["x.ts", "y.ts", "p.ts"]);
        assert_eq!(
            verify_p1_ir_01_postcondition(
                &old_deps,
                &new_deps,
                &approx_changed,
                &surviving_without_q,
                &miss_q
            ),
            Ok(())
        );

        // Missing conservative_fallback_triggered flag when approx_changed is non-empty fails immediately.
        let no_flag = IncrementalUpdateReport {
            conservative_fallback_triggered: false,
            reresolved_files: set(&["x.ts", "y.ts", "p.ts", "q.ts"]),
            ..Default::default()
        };
        assert_eq!(
            verify_p1_ir_01_postcondition(
                &old_deps,
                &new_deps,
                &approx_changed,
                &surviving,
                &no_flag
            ),
            Err(IrInvariantError::ConservativeInvalidationViolated {
                changed_file: "x.ts".to_string(),
                missed_dependent: "x.ts".to_string(),
            })
        );

        // Empty approx_changed_files succeeds even without conservative_fallback_triggered.
        assert_eq!(
            verify_p1_ir_01_postcondition(
                &old_deps,
                &new_deps,
                &BTreeSet::new(),
                &surviving,
                &IncrementalUpdateReport::default()
            ),
            Ok(())
        );
    }
}
