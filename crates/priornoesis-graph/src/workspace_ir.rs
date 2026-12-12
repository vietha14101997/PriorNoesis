#[cfg(feature = "lang-bash")]
use crate::bash_ir::BashGraphBuilder;
#[cfg(feature = "lang-c")]
use crate::c_ir::CGraphBuilder;
#[cfg(feature = "lang-cpp")]
use crate::cpp_ir::CppGraphBuilder;
#[cfg(feature = "lang-csharp")]
use crate::csharp_ir::CSharpGraphBuilder;
#[cfg(feature = "lang-go")]
use crate::go_ir::{is_go_manifest as is_go_manifest_file, GoGraphBuilder};
#[cfg(feature = "lang-java")]
use crate::java_ir::JavaGraphBuilder;
#[cfg(feature = "lang-kotlin")]
use crate::kotlin_ir::KotlinGraphBuilder;
use crate::scanner::KotlinPhysicalInventory;
#[cfg(feature = "lang-swift")]
use crate::swift_ir::SwiftGraphBuilder;
use crate::scanner::SwiftPhysicalInventory;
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
use crate::{Confidence, IrIdentityStability};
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
#[inline]
fn has_csproj_filename(fname: &str) -> bool {
    let b = fname.as_bytes();
    b.len() > 7 && b[b.len() - 7..].eq_ignore_ascii_case(b".csproj")
}

#[allow(dead_code)]
pub(crate) fn is_csharp_manifest(rel: &str) -> bool {
    let p = normalize_ws_rel_path(rel);
    let fname = p.rsplit('/').next().unwrap_or(p.as_str());
    fname.eq_ignore_ascii_case("Directory.Build.props")
        || fname.eq_ignore_ascii_case("Directory.Build.targets")
        || has_csproj_filename(fname)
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

#[allow(dead_code)]
pub(crate) fn is_go_manifest(rel: &str) -> bool {
    let p = normalize_ws_rel_path(rel);
    let fname = p.rsplit('/').next().unwrap_or(p.as_str());
    matches!(fname, "go.mod" | "go.work")
}

#[cfg(feature = "lang-go")]
fn project_go_manifests(manifests: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, Vec<u8>> {
    manifests
        .iter()
        .filter(|(k, _)| is_go_manifest_file(k))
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

#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FastDeltaOutcome {
    #[default]
    NotAttempted,
    Committed,
    ValidationRollbackFallback,
    PostCheckRollback,
}

#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FullMergeOutcome {
    #[default]
    NotExecuted,
    Committed,
    PostCheckRollback,
}

pub(crate) const PARTITION_SLOTS: usize = 11;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum PartitionKind {
    Python = 0,
    TsJs = 1,
    Rust = 2,
    Go = 3,
    Java = 4,
    CSharp = 5,
    Bash = 6,
    C = 7,
    Cpp = 8,
    Kotlin = 9,
    Swift = 10,
}

impl PartitionKind {
    pub const ALL: [Self; PARTITION_SLOTS] = [
        Self::Python,
        Self::TsJs,
        Self::Rust,
        Self::Go,
        Self::Java,
        Self::CSharp,
        Self::Bash,
        Self::C,
        Self::Cpp,
        Self::Kotlin,
        Self::Swift,
    ];

    pub const fn slot_idx(self) -> usize {
        self as usize
    }

    pub const fn cache_name(self) -> &'static str {
        match self {
            Self::Python => "python",
            Self::TsJs => "ts_js",
            Self::Rust => "rust",
            Self::Go => "go",
            Self::Java => "java",
            Self::CSharp => "csharp",
            Self::Bash => "bash",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Kotlin => "kotlin",
            Self::Swift => "swift",
        }
    }

    pub const fn waiter_ns(self) -> &'static str {
        match self {
            Self::Python => "py",
            Self::TsJs => "tsjs",
            Self::Rust => "rs",
            Self::Go => "go",
            Self::Java => "java",
            Self::CSharp => "cs",
            Self::Bash => "bash",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Kotlin => "kt",
            Self::Swift => "sw",
        }
    }

    pub const fn sets_conservative_fallback_on_initial_create(self) -> bool {
        matches!(
            self,
            Self::TsJs
                | Self::Rust
                | Self::Go
                | Self::Java
                | Self::CSharp
                | Self::Bash
                | Self::C
                | Self::Cpp
                | Self::Kotlin
                | Self::Swift
        )
    }

    pub const fn is_compiled(self) -> bool {
        match self {
            Self::Python => cfg!(feature = "lang-python"),
            Self::TsJs => cfg!(any(feature = "lang-typescript", feature = "lang-javascript")),
            Self::Rust => cfg!(feature = "lang-rust"),
            Self::Go => cfg!(feature = "lang-go"),
            Self::Java => cfg!(feature = "lang-java"),
            Self::CSharp => cfg!(feature = "lang-csharp"),
            Self::Bash => cfg!(feature = "lang-bash"),
            Self::C => cfg!(feature = "lang-c"),
            Self::Cpp => cfg!(feature = "lang-cpp"),
            Self::Kotlin => cfg!(feature = "lang-kotlin"),
            Self::Swift => cfg!(feature = "lang-swift"),
        }
    }

    pub fn from_cache_name(name: &str) -> Option<Self> {
        match name {
            "python" => Some(Self::Python),
            "ts_js" => Some(Self::TsJs),
            "rust" => Some(Self::Rust),
            "go" => Some(Self::Go),
            "java" => Some(Self::Java),
            "csharp" => Some(Self::CSharp),
            "bash" => Some(Self::Bash),
            "c" => Some(Self::C),
            "cpp" => Some(Self::Cpp),
            "kotlin" => Some(Self::Kotlin),
            "swift" => Some(Self::Swift),
            _ => None,
        }
    }

    pub fn for_manifest(norm_rel: &str) -> Option<Self> {
        if is_rust_manifest(norm_rel) {
            Some(Self::Rust)
        } else if is_ts_js_manifest(norm_rel) {
            Some(Self::TsJs)
        } else if is_go_manifest(norm_rel) {
            Some(Self::Go)
        } else if is_csharp_manifest(norm_rel) {
            Some(Self::CSharp)
        } else {
            None
        }
    }

    pub fn for_source(norm_rel: &str) -> Option<Self> {
        if norm_rel.ends_with(".py") || norm_rel.ends_with(".pyi") {
            Some(Self::Python)
        } else if norm_rel.ends_with(".rs") {
            Some(Self::Rust)
        } else if norm_rel.ends_with(".go") {
            Some(Self::Go)
        } else if norm_rel.ends_with(".java") {
            Some(Self::Java)
        } else if norm_rel.ends_with(".cs") {
            Some(Self::CSharp)
        } else if crate::scanner::is_bash_candidate_path(norm_rel) {
            Some(Self::Bash)
        } else if crate::scanner::is_c_candidate_path(norm_rel) {
            Some(Self::C)
        } else if crate::scanner::is_cpp_candidate_path(norm_rel) {
            Some(Self::Cpp)
        } else if crate::scanner::is_kotlin_candidate_path(norm_rel) {
            Some(Self::Kotlin)
        } else if crate::scanner::is_swift_candidate_path(norm_rel) {
            Some(Self::Swift)
        } else if norm_rel.ends_with(".ts")
            || norm_rel.ends_with(".tsx")
            || norm_rel.ends_with(".mts")
            || norm_rel.ends_with(".cts")
            || norm_rel.ends_with(".d.ts")
            || norm_rel.ends_with(".d.mts")
            || norm_rel.ends_with(".d.cts")
            || norm_rel.ends_with(".js")
            || norm_rel.ends_with(".jsx")
            || norm_rel.ends_with(".mjs")
            || norm_rel.ends_with(".cjs")
        {
            Some(Self::TsJs)
        } else {
            None
        }
    }

    pub fn is_enabled_source(self, norm_rel: &str) -> bool {
        match self {
            Self::Python => cfg!(feature = "lang-python"),
            Self::Rust => cfg!(feature = "lang-rust"),
            Self::Go => cfg!(feature = "lang-go"),
            Self::Java => cfg!(feature = "lang-java"),
            Self::CSharp => cfg!(feature = "lang-csharp"),
            Self::Bash => cfg!(feature = "lang-bash"),
            Self::C => cfg!(feature = "lang-c"),
            Self::Cpp => cfg!(feature = "lang-cpp"),
            Self::Kotlin => cfg!(feature = "lang-kotlin"),
            Self::Swift => cfg!(feature = "lang-swift"),
            Self::TsJs => {
                #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
                {
                    TsJsDialect::from_rel_path(norm_rel)
                        .and_then(|d| d.tree_sitter_language())
                        .is_some()
                }
                #[cfg(not(any(feature = "lang-typescript", feature = "lang-javascript")))]
                {
                    let _ = norm_rel;
                    false
                }
            }
        }
    }
}

pub(crate) fn partition_name_for_manifest(rel_path: &str) -> Option<&'static str> {
    PartitionKind::for_manifest(rel_path).map(PartitionKind::cache_name)
}

#[allow(dead_code)]
pub(crate) trait LanguagePartition {
    fn graph(&self) -> &GraphIr;
    fn apply_changes_with_staged_check<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        check_fn: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>;
    fn apply_changes_partition(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>;
    fn export_cache_entries(
        &self,
    ) -> Result<Vec<crate::ir_cache::ExportedPartitionFile>, crate::ir_cache::IrCacheError>;
}

#[cfg(feature = "lang-python")]
impl LanguagePartition for PythonGraphBuilder {
    fn graph(&self) -> &GraphIr {
        Self::graph(self)
    }

    fn apply_changes_with_staged_check<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        _updated_manifests: &BTreeMap<String, Vec<u8>>,
        _removed_manifests: &BTreeSet<String>,
        check_fn: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        Self::apply_changes_with_staged_check(self, updated_sources, removed_sources, check_fn)
    }

    fn apply_changes_partition(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        _updated_manifests: &BTreeMap<String, Vec<u8>>,
        _removed_manifests: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        Self::apply_changes(self, updated_sources, removed_sources)
    }

    fn export_cache_entries(
        &self,
    ) -> Result<Vec<crate::ir_cache::ExportedPartitionFile>, crate::ir_cache::IrCacheError> {
        Self::export_cache_entries(self)
    }
}

#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
impl LanguagePartition for TsJsGraphBuilder {
    fn graph(&self) -> &GraphIr {
        Self::graph(self)
    }

    fn apply_changes_with_staged_check<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        check_fn: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        Self::apply_changes_with_staged_check(
            self,
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
            check_fn,
        )
    }

    fn apply_changes_partition(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        Self::apply_changes(
            self,
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
        )
    }

    fn export_cache_entries(
        &self,
    ) -> Result<Vec<crate::ir_cache::ExportedPartitionFile>, crate::ir_cache::IrCacheError> {
        Self::export_cache_entries(self)
    }
}

#[cfg(feature = "lang-rust")]
impl LanguagePartition for RustGraphBuilder {
    fn graph(&self) -> &GraphIr {
        Self::graph(self)
    }

    fn apply_changes_with_staged_check<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        check_fn: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        Self::apply_changes_with_staged_check(
            self,
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
            check_fn,
        )
    }

    fn apply_changes_partition(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        Self::apply_changes(
            self,
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
        )
    }

    fn export_cache_entries(
        &self,
    ) -> Result<Vec<crate::ir_cache::ExportedPartitionFile>, crate::ir_cache::IrCacheError> {
        Self::export_cache_entries(self)
    }
}

#[cfg(feature = "lang-go")]
impl LanguagePartition for GoGraphBuilder {
    fn graph(&self) -> &GraphIr {
        Self::graph(self)
    }

    fn apply_changes_with_staged_check<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        check_fn: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        Self::apply_changes_with_staged_check(
            self,
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
            check_fn,
        )
    }

    fn apply_changes_partition(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        Self::apply_changes(
            self,
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
        )
    }

    fn export_cache_entries(
        &self,
    ) -> Result<Vec<crate::ir_cache::ExportedPartitionFile>, crate::ir_cache::IrCacheError> {
        Self::export_cache_entries(self)
    }
}

#[cfg(feature = "lang-java")]
impl LanguagePartition for JavaGraphBuilder {
    fn graph(&self) -> &GraphIr {
        Self::graph(self)
    }

    fn apply_changes_with_staged_check<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        check_fn: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        Self::apply_changes_with_staged_check(
            self,
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
            check_fn,
        )
    }

    fn apply_changes_partition(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        Self::apply_changes(
            self,
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
        )
    }

    fn export_cache_entries(
        &self,
    ) -> Result<Vec<crate::ir_cache::ExportedPartitionFile>, crate::ir_cache::IrCacheError> {
        Self::export_cache_entries(self)
    }
}

#[cfg(feature = "lang-csharp")]
impl LanguagePartition for CSharpGraphBuilder {
    fn graph(&self) -> &GraphIr {
        Self::graph(self)
    }

    fn apply_changes_with_staged_check<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        check_fn: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        Self::apply_changes_with_staged_check(
            self,
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
            check_fn,
        )
    }

    fn apply_changes_partition(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        Self::apply_changes(
            self,
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
        )
    }

    fn export_cache_entries(
        &self,
    ) -> Result<Vec<crate::ir_cache::ExportedPartitionFile>, crate::ir_cache::IrCacheError> {
        Self::export_cache_entries(self)
    }
}

#[cfg(feature = "lang-bash")]
impl LanguagePartition for BashGraphBuilder {
    fn graph(&self) -> &GraphIr {
        Self::graph(self)
    }

    fn apply_changes_with_staged_check<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        _updated_manifests: &BTreeMap<String, Vec<u8>>,
        _removed_manifests: &BTreeSet<String>,
        check_fn: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        Self::apply_changes_with_staged_check(self, updated_sources, removed_sources, check_fn)
    }

    fn apply_changes_partition(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        _updated_manifests: &BTreeMap<String, Vec<u8>>,
        _removed_manifests: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        Self::apply_changes(self, updated_sources, removed_sources)
    }

    fn export_cache_entries(
        &self,
    ) -> Result<Vec<crate::ir_cache::ExportedPartitionFile>, crate::ir_cache::IrCacheError> {
        Self::export_cache_entries(self)
    }
}

#[cfg(feature = "lang-c")]
impl LanguagePartition for CGraphBuilder {
    fn graph(&self) -> &GraphIr {
        Self::graph(self)
    }

    fn apply_changes_with_staged_check<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        _updated_manifests: &BTreeMap<String, Vec<u8>>,
        _removed_manifests: &BTreeSet<String>,
        check_fn: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        Self::apply_changes_with_staged_check(self, updated_sources, removed_sources, check_fn)
    }

    fn apply_changes_partition(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        _updated_manifests: &BTreeMap<String, Vec<u8>>,
        _removed_manifests: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        Self::apply_changes(self, updated_sources, removed_sources)
    }

    fn export_cache_entries(
        &self,
    ) -> Result<Vec<crate::ir_cache::ExportedPartitionFile>, crate::ir_cache::IrCacheError> {
        Self::export_cache_entries(self)
    }
}

#[cfg(feature = "lang-cpp")]
impl LanguagePartition for CppGraphBuilder {
    fn graph(&self) -> &GraphIr {
        Self::graph(self)
    }

    fn apply_changes_with_staged_check<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        _updated_manifests: &BTreeMap<String, Vec<u8>>,
        _removed_manifests: &BTreeSet<String>,
        check_fn: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        Self::apply_changes_with_staged_check(self, updated_sources, removed_sources, check_fn)
    }

    fn apply_changes_partition(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        _updated_manifests: &BTreeMap<String, Vec<u8>>,
        _removed_manifests: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        Self::apply_changes(self, updated_sources, removed_sources)
    }

    fn export_cache_entries(
        &self,
    ) -> Result<Vec<crate::ir_cache::ExportedPartitionFile>, crate::ir_cache::IrCacheError> {
        Self::export_cache_entries(self)
    }
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
enum PartitionInstance {
    #[cfg(feature = "lang-python")]
    Python(PythonGraphBuilder),
    #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
    TsJs(TsJsGraphBuilder),
    #[cfg(feature = "lang-rust")]
    Rust(RustGraphBuilder),
    #[cfg(feature = "lang-go")]
    Go(Box<GoGraphBuilder>),
    #[cfg(feature = "lang-java")]
    Java(Box<JavaGraphBuilder>),
    #[cfg(feature = "lang-csharp")]
    CSharp(Box<CSharpGraphBuilder>),
    #[cfg(feature = "lang-bash")]
    Bash(Box<BashGraphBuilder>),
    #[cfg(feature = "lang-c")]
    C(Box<CGraphBuilder>),
    #[cfg(feature = "lang-cpp")]
    Cpp(Box<CppGraphBuilder>),
    #[cfg(feature = "lang-kotlin")]
    Kotlin(Box<KotlinGraphBuilder>),
    #[cfg(feature = "lang-swift")]
    Swift(Box<SwiftGraphBuilder>),
}

impl LanguagePartition for PartitionInstance {
    fn graph(&self) -> &GraphIr {
        match self {
            #[cfg(feature = "lang-python")]
            Self::Python(b) => LanguagePartition::graph(b),
            #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
            Self::TsJs(b) => LanguagePartition::graph(b),
            #[cfg(feature = "lang-rust")]
            Self::Rust(b) => LanguagePartition::graph(b),
            #[cfg(feature = "lang-go")]
            Self::Go(b) => LanguagePartition::graph(b.as_ref()),
            #[cfg(feature = "lang-java")]
            Self::Java(b) => LanguagePartition::graph(b.as_ref()),
            #[cfg(feature = "lang-csharp")]
            Self::CSharp(b) => LanguagePartition::graph(b.as_ref()),
            #[cfg(feature = "lang-bash")]
            Self::Bash(b) => LanguagePartition::graph(b.as_ref()),
            #[cfg(feature = "lang-c")]
            Self::C(b) => LanguagePartition::graph(b.as_ref()),
            #[cfg(feature = "lang-cpp")]
            Self::Cpp(b) => LanguagePartition::graph(b.as_ref()),
            #[cfg(feature = "lang-kotlin")]
            Self::Kotlin(b) => LanguagePartition::graph(b.as_ref()),
            #[cfg(feature = "lang-swift")]
            Self::Swift(b) => LanguagePartition::graph(b.as_ref()),
        }
    }

    fn apply_changes_with_staged_check<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        check_fn: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        match self {
            #[cfg(feature = "lang-python")]
            Self::Python(b) => LanguagePartition::apply_changes_with_staged_check(
                b,
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
                check_fn,
            ),
            #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
            Self::TsJs(b) => LanguagePartition::apply_changes_with_staged_check(
                b,
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
                check_fn,
            ),
            #[cfg(feature = "lang-rust")]
            Self::Rust(b) => LanguagePartition::apply_changes_with_staged_check(
                b,
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
                check_fn,
            ),
            #[cfg(feature = "lang-go")]
            Self::Go(b) => LanguagePartition::apply_changes_with_staged_check(
                b.as_mut(),
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
                check_fn,
            ),
            #[cfg(feature = "lang-java")]
            Self::Java(b) => LanguagePartition::apply_changes_with_staged_check(
                b.as_mut(),
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
                check_fn,
            ),
            #[cfg(feature = "lang-csharp")]
            Self::CSharp(b) => LanguagePartition::apply_changes_with_staged_check(
                b.as_mut(),
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
                check_fn,
            ),
            #[cfg(feature = "lang-bash")]
            Self::Bash(b) => LanguagePartition::apply_changes_with_staged_check(
                b.as_mut(),
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
                check_fn,
            ),
            #[cfg(feature = "lang-c")]
            Self::C(b) => LanguagePartition::apply_changes_with_staged_check(
                b.as_mut(),
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
                check_fn,
            ),
            #[cfg(feature = "lang-cpp")]
            Self::Cpp(b) => LanguagePartition::apply_changes_with_staged_check(
                b.as_mut(),
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
                check_fn,
            ),
            #[cfg(feature = "lang-kotlin")]
            Self::Kotlin(b) => LanguagePartition::apply_changes_with_staged_check(
                b.as_mut(),
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
                check_fn,
            ),
            #[cfg(feature = "lang-swift")]
            Self::Swift(b) => LanguagePartition::apply_changes_with_staged_check(
                b.as_mut(),
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
                check_fn,
            ),
        }
    }

    fn apply_changes_partition(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        match self {
            #[cfg(feature = "lang-python")]
            Self::Python(b) => LanguagePartition::apply_changes_partition(
                b,
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
            ),
            #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
            Self::TsJs(b) => LanguagePartition::apply_changes_partition(
                b,
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
            ),
            #[cfg(feature = "lang-rust")]
            Self::Rust(b) => LanguagePartition::apply_changes_partition(
                b,
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
            ),
            #[cfg(feature = "lang-go")]
            Self::Go(b) => LanguagePartition::apply_changes_partition(
                b.as_mut(),
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
            ),
            #[cfg(feature = "lang-java")]
            Self::Java(b) => LanguagePartition::apply_changes_partition(
                b.as_mut(),
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
            ),
            #[cfg(feature = "lang-csharp")]
            Self::CSharp(b) => LanguagePartition::apply_changes_partition(
                b.as_mut(),
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
            ),
            #[cfg(feature = "lang-bash")]
            Self::Bash(b) => LanguagePartition::apply_changes_partition(
                b.as_mut(),
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
            ),
            #[cfg(feature = "lang-c")]
            Self::C(b) => LanguagePartition::apply_changes_partition(
                b.as_mut(),
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
            ),
            #[cfg(feature = "lang-cpp")]
            Self::Cpp(b) => LanguagePartition::apply_changes_partition(
                b.as_mut(),
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
            ),
            #[cfg(feature = "lang-kotlin")]
            Self::Kotlin(b) => LanguagePartition::apply_changes_partition(
                b.as_mut(),
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
            ),
            #[cfg(feature = "lang-swift")]
            Self::Swift(b) => LanguagePartition::apply_changes_partition(
                b.as_mut(),
                updated_sources,
                removed_sources,
                updated_manifests,
                removed_manifests,
            ),
        }
    }

    fn export_cache_entries(
        &self,
    ) -> Result<Vec<crate::ir_cache::ExportedPartitionFile>, crate::ir_cache::IrCacheError> {
        match self {
            #[cfg(feature = "lang-python")]
            Self::Python(b) => LanguagePartition::export_cache_entries(b),
            #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
            Self::TsJs(b) => LanguagePartition::export_cache_entries(b),
            #[cfg(feature = "lang-rust")]
            Self::Rust(b) => LanguagePartition::export_cache_entries(b),
            #[cfg(feature = "lang-go")]
            Self::Go(b) => LanguagePartition::export_cache_entries(b.as_ref()),
            #[cfg(feature = "lang-java")]
            Self::Java(b) => LanguagePartition::export_cache_entries(b.as_ref()),
            #[cfg(feature = "lang-csharp")]
            Self::CSharp(b) => LanguagePartition::export_cache_entries(b.as_ref()),
            #[cfg(feature = "lang-bash")]
            Self::Bash(b) => LanguagePartition::export_cache_entries(b.as_ref()),
            #[cfg(feature = "lang-c")]
            Self::C(b) => LanguagePartition::export_cache_entries(b.as_ref()),
            #[cfg(feature = "lang-cpp")]
            Self::Cpp(b) => LanguagePartition::export_cache_entries(b.as_ref()),
            #[cfg(feature = "lang-kotlin")]
            Self::Kotlin(b) => LanguagePartition::export_cache_entries(b.as_ref()),
            #[cfg(feature = "lang-swift")]
            Self::Swift(b) => LanguagePartition::export_cache_entries(b.as_ref()),
        }
    }
}

fn build_partition_from_sources_with_inventories(
    kind: PartitionKind,
    sources: &BTreeMap<String, Vec<u8>>,
    all_manifests: &BTreeMap<String, Vec<u8>>,
    c_rejected_header_paths: &BTreeSet<String>,
    cpp_rejected_header_paths: &BTreeSet<String>,
    kotlin_inventory: &KotlinPhysicalInventory,
    swift_inventory: &SwiftPhysicalInventory,
    #[allow(unused_variables)] dirty_overlay: bool,
) -> Result<Option<PartitionInstance>, DirtyWorkspaceError> {
    if sources.is_empty() {
        return Ok(None);
    }
    match kind {
        PartitionKind::Python => {
            #[cfg(feature = "lang-python")]
            {
                Ok(Some(PartitionInstance::Python(
                    PythonGraphBuilder::build_full_from_map(sources)?,
                )))
            }
            #[cfg(not(feature = "lang-python"))]
            {
                Ok(None)
            }
        }
        PartitionKind::TsJs => {
            #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
            {
                let has_enabled = sources.keys().any(|k| kind.is_enabled_source(k));
                if !has_enabled {
                    return Ok(None);
                }
                let ts_manifests = if dirty_overlay {
                    copy_overlay_manifest_projection(all_manifests, is_ts_js_manifest)?
                } else {
                    project_ts_js_manifests(all_manifests)
                };
                Ok(Some(PartitionInstance::TsJs(
                    TsJsGraphBuilder::build_full_from_map_with_manifests(sources, &ts_manifests)?,
                )))
            }
            #[cfg(not(any(feature = "lang-typescript", feature = "lang-javascript")))]
            {
                let _ = all_manifests;
                Ok(None)
            }
        }
        PartitionKind::Rust => {
            #[cfg(feature = "lang-rust")]
            {
                let rs_manifests = if dirty_overlay {
                    copy_overlay_manifest_projection(all_manifests, is_rust_manifest)?
                } else {
                    project_rust_manifests(all_manifests)
                };
                Ok(Some(PartitionInstance::Rust(
                    RustGraphBuilder::build_full_from_map_with_manifests(sources, &rs_manifests)?,
                )))
            }
            #[cfg(not(feature = "lang-rust"))]
            {
                let _ = all_manifests;
                Ok(None)
            }
        }
        PartitionKind::Go => {
            #[cfg(feature = "lang-go")]
            {
                let go_manifests = if dirty_overlay {
                    copy_overlay_manifest_projection(all_manifests, is_go_manifest_file)?
                } else {
                    project_go_manifests(all_manifests)
                };
                Ok(Some(PartitionInstance::Go(Box::new(
                    GoGraphBuilder::build_full_from_map_with_manifests(sources, &go_manifests)?,
                ))))
            }
            #[cfg(not(feature = "lang-go"))]
            {
                let _ = all_manifests;
                Ok(None)
            }
        }
        PartitionKind::Java => {
            #[cfg(feature = "lang-java")]
            {
                Ok(Some(PartitionInstance::Java(Box::new(
                    JavaGraphBuilder::build_full_from_map_with_manifests(sources, all_manifests)?,
                ))))
            }
            #[cfg(not(feature = "lang-java"))]
            {
                let _ = all_manifests;
                Ok(None)
            }
        }
        PartitionKind::CSharp => {
            #[cfg(feature = "lang-csharp")]
            {
                Ok(Some(PartitionInstance::CSharp(Box::new(
                    CSharpGraphBuilder::build_from_sources_and_manifests(sources, all_manifests),
                ))))
            }
            #[cfg(not(feature = "lang-csharp"))]
            {
                let _ = all_manifests;
                Ok(None)
            }
        }
        PartitionKind::Bash => {
            #[cfg(feature = "lang-bash")]
            {
                let _ = all_manifests;
                let builder = BashGraphBuilder::build_from_sources(sources);
                if builder.graph().files.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(PartitionInstance::Bash(Box::new(builder))))
                }
            }
            #[cfg(not(feature = "lang-bash"))]
            {
                let _ = all_manifests;
                Ok(None)
            }
        }
        PartitionKind::C => {
            #[cfg(feature = "lang-c")]
            {
                let _ = all_manifests;
                let builder = CGraphBuilder::build_from_sources_with_rejected_headers(
                    sources,
                    c_rejected_header_paths,
                );
                if builder.graph().files.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(PartitionInstance::C(Box::new(builder))))
                }
            }
            #[cfg(not(feature = "lang-c"))]
            {
                let _ = (all_manifests, c_rejected_header_paths);
                Ok(None)
            }
        }
        PartitionKind::Cpp => {
            #[cfg(feature = "lang-cpp")]
            {
                let _ = all_manifests;
                let builder = CppGraphBuilder::build_from_sources_with_rejected_headers(
                    sources,
                    cpp_rejected_header_paths,
                );
                if builder.graph().files.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(PartitionInstance::Cpp(Box::new(builder))))
                }
            }
            #[cfg(not(feature = "lang-cpp"))]
            {
                let _ = (all_manifests, cpp_rejected_header_paths);
                Ok(None)
            }
        }
        PartitionKind::Kotlin => {
            #[cfg(feature = "lang-kotlin")]
            {
                let _ = all_manifests;
                let builder =
                    KotlinGraphBuilder::build_from_sources_with_inventory(sources, kotlin_inventory);
                if builder.graph().files.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(PartitionInstance::Kotlin(Box::new(builder))))
                }
            }
            #[cfg(not(feature = "lang-kotlin"))]
            {
                let _ = (all_manifests, kotlin_inventory);
                Ok(None)
            }
        }
        PartitionKind::Swift => {
            #[cfg(feature = "lang-swift")]
            {
                let _ = all_manifests;
                let builder =
                    SwiftGraphBuilder::build_from_sources_with_inventory(sources, swift_inventory);
                if builder.graph().files.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(PartitionInstance::Swift(Box::new(builder))))
                }
            }
            #[cfg(not(feature = "lang-swift"))]
            {
                let _ = (all_manifests, swift_inventory);
                Ok(None)
            }
        }
    }
}

fn hydrate_partition_from_entries(
    kind: PartitionKind,
    entries: &[&crate::ir_cache::HydratedPartitionFile],
    all_manifests: &BTreeMap<String, Vec<u8>>,
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
) -> Result<Option<PartitionInstance>, crate::ir_cache::IrCacheError> {
    if entries.is_empty() {
        return Ok(None);
    }
    match kind {
        PartitionKind::Python => {
            #[cfg(feature = "lang-python")]
            {
                let _ = all_manifests;
                Ok(Some(PartitionInstance::Python(
                    PythonGraphBuilder::from_hydrated_entries(
                        entries,
                        max_blob_bytes,
                        max_total_bytes,
                        decoded_acc,
                    )?,
                )))
            }
            #[cfg(not(feature = "lang-python"))]
            {
                let _ = (all_manifests, max_blob_bytes, max_total_bytes, decoded_acc);
                Err(crate::ir_cache::IrCacheError::Integrity(
                    "cached python entries present while lang-python is disabled".to_string(),
                ))
            }
        }
        PartitionKind::TsJs => {
            #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
            {
                let ts_manifests = project_ts_js_manifests(all_manifests);
                Ok(Some(PartitionInstance::TsJs(
                    TsJsGraphBuilder::from_hydrated_entries(
                        entries,
                        ts_manifests,
                        max_blob_bytes,
                        max_total_bytes,
                        decoded_acc,
                    )?,
                )))
            }
            #[cfg(not(any(feature = "lang-typescript", feature = "lang-javascript")))]
            {
                let _ = (all_manifests, max_blob_bytes, max_total_bytes, decoded_acc);
                Err(crate::ir_cache::IrCacheError::Integrity(
                    "cached ts_js entries present while ts/js features are disabled".to_string(),
                ))
            }
        }
        PartitionKind::Rust => {
            #[cfg(feature = "lang-rust")]
            {
                let rs_manifests = project_rust_manifests(all_manifests);
                Ok(Some(PartitionInstance::Rust(
                    RustGraphBuilder::from_hydrated_entries(
                        entries,
                        rs_manifests,
                        max_blob_bytes,
                        max_total_bytes,
                        decoded_acc,
                    )?,
                )))
            }
            #[cfg(not(feature = "lang-rust"))]
            {
                let _ = (all_manifests, max_blob_bytes, max_total_bytes, decoded_acc);
                Err(crate::ir_cache::IrCacheError::Integrity(
                    "cached rust entries present while lang-rust is disabled".to_string(),
                ))
            }
        }
        PartitionKind::Go => {
            #[cfg(feature = "lang-go")]
            {
                let go_manifests = project_go_manifests(all_manifests);
                Ok(Some(PartitionInstance::Go(Box::new(
                    GoGraphBuilder::from_hydrated_entries(
                        entries,
                        go_manifests,
                        max_blob_bytes,
                        max_total_bytes,
                        decoded_acc,
                    )?,
                ))))
            }
            #[cfg(not(feature = "lang-go"))]
            {
                let _ = (all_manifests, max_blob_bytes, max_total_bytes, decoded_acc);
                Err(crate::ir_cache::IrCacheError::Integrity(
                    "cached go entries present while lang-go is disabled".to_string(),
                ))
            }
        }
        PartitionKind::Java => {
            #[cfg(feature = "lang-java")]
            {
                Ok(Some(PartitionInstance::Java(Box::new(
                    JavaGraphBuilder::from_hydrated_entries(
                        entries,
                        all_manifests.clone(),
                        max_blob_bytes,
                        max_total_bytes,
                        decoded_acc,
                    )?,
                ))))
            }
            #[cfg(not(feature = "lang-java"))]
            {
                let _ = (all_manifests, max_blob_bytes, max_total_bytes, decoded_acc);
                Err(crate::ir_cache::IrCacheError::Integrity(
                    "cached java entries present while lang-java is disabled".to_string(),
                ))
            }
        }
        PartitionKind::CSharp => {
            #[cfg(feature = "lang-csharp")]
            {
                Ok(Some(PartitionInstance::CSharp(Box::new(
                    CSharpGraphBuilder::from_hydrated_entries(
                        entries,
                        all_manifests.clone(),
                        max_blob_bytes,
                        max_total_bytes,
                        decoded_acc,
                    )?,
                ))))
            }
            #[cfg(not(feature = "lang-csharp"))]
            {
                let _ = (all_manifests, max_blob_bytes, max_total_bytes, decoded_acc);
                Err(crate::ir_cache::IrCacheError::Integrity(
                    "cached csharp entries present while lang-csharp is disabled".to_string(),
                ))
            }
        }
        PartitionKind::Bash => {
            #[cfg(feature = "lang-bash")]
            {
                let _ = all_manifests;
                Ok(Some(PartitionInstance::Bash(Box::new(
                    BashGraphBuilder::from_hydrated_entries(
                        entries,
                        max_blob_bytes,
                        max_total_bytes,
                        decoded_acc,
                    )?,
                ))))
            }
            #[cfg(not(feature = "lang-bash"))]
            {
                let _ = (all_manifests, max_blob_bytes, max_total_bytes, decoded_acc);
                Err(crate::ir_cache::IrCacheError::Integrity(
                    "cached bash entries present while lang-bash is disabled".to_string(),
                ))
            }
        }
        PartitionKind::C => {
            #[cfg(feature = "lang-c")]
            {
                let _ = all_manifests;
                Ok(Some(PartitionInstance::C(Box::new(
                    CGraphBuilder::from_hydrated_entries(
                        entries,
                        max_blob_bytes,
                        max_total_bytes,
                        decoded_acc,
                    )?,
                ))))
            }
            #[cfg(not(feature = "lang-c"))]
            {
                let _ = (all_manifests, max_blob_bytes, max_total_bytes, decoded_acc);
                Err(crate::ir_cache::IrCacheError::Integrity(
                    "cached c entries present while lang-c is disabled".to_string(),
                ))
            }
        }
        PartitionKind::Cpp => {
            #[cfg(feature = "lang-cpp")]
            {
                let _ = all_manifests;
                Ok(Some(PartitionInstance::Cpp(Box::new(
                    CppGraphBuilder::from_hydrated_entries(
                        entries,
                        max_blob_bytes,
                        max_total_bytes,
                        decoded_acc,
                    )?,
                ))))
            }
            #[cfg(not(feature = "lang-cpp"))]
            {
                let _ = (all_manifests, max_blob_bytes, max_total_bytes, decoded_acc);
                Err(crate::ir_cache::IrCacheError::Integrity(
                    "cached cpp entries present while lang-cpp is disabled".to_string(),
                ))
            }
        }
        PartitionKind::Kotlin => {
            #[cfg(feature = "lang-kotlin")]
            {
                let _ = all_manifests;
                Ok(Some(PartitionInstance::Kotlin(Box::new(
                    KotlinGraphBuilder::from_hydrated_entries(
                        entries,
                        max_blob_bytes,
                        max_total_bytes,
                        decoded_acc,
                    )?,
                ))))
            }
            #[cfg(not(feature = "lang-kotlin"))]
            {
                let _ = (all_manifests, max_blob_bytes, max_total_bytes, decoded_acc);
                Err(crate::ir_cache::IrCacheError::Integrity(
                    "cached kotlin entries present while lang-kotlin is disabled".to_string(),
                ))
            }
        }
        PartitionKind::Swift => {
            #[cfg(feature = "lang-swift")]
            {
                let _ = all_manifests;
                Ok(Some(PartitionInstance::Swift(Box::new(
                    SwiftGraphBuilder::from_hydrated_entries(
                        entries,
                        max_blob_bytes,
                        max_total_bytes,
                        decoded_acc,
                    )?,
                ))))
            }
            #[cfg(not(feature = "lang-swift"))]
            {
                let _ = (all_manifests, max_blob_bytes, max_total_bytes, decoded_acc);
                Err(crate::ir_cache::IrCacheError::Integrity(
                    "cached swift entries present while lang-swift is disabled".to_string(),
                ))
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct WorkspaceGraphBuilder {
    graph: GraphIr,
    manifests: BTreeMap<String, Vec<u8>>,
    slots: [Option<PartitionInstance>; PARTITION_SLOTS],
    c_rejected_header_paths: BTreeSet<String>,
    c_rejected_inventory_known: bool,
    cpp_rejected_header_paths: BTreeSet<String>,
    cpp_rejected_inventory_known: bool,
    kotlin_inventory: KotlinPhysicalInventory,
    kotlin_inventory_known: bool,
    swift_inventory: SwiftPhysicalInventory,
    swift_inventory_known: bool,
    last_apply_fast_delta_outcome: FastDeltaOutcome,
    last_apply_full_merge_outcome: FullMergeOutcome,
}

pub(crate) fn workspace_waiter_key(ns: &str, raw_key: &str) -> String {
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
        "kt" => {
            if raw_key.starts_with("kt:") {
                raw_key.to_string()
            } else {
                format!("kt:{raw_key}")
            }
        }
        "sw" => {
            if raw_key.starts_with("sw:") {
                raw_key.to_string()
            } else {
                format!("sw:{raw_key}")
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
        for (rel, meta) in &part.go_file_ownership_meta {
            if merged.go_file_ownership_meta.contains_key(rel) {
                return Err(IrInvariantError::DanglingEdgeSource {
                    src: format!("duplicate Go ownership meta in workspace merge: {rel}"),
                });
            }
            merged
                .go_file_ownership_meta
                .insert(rel.clone(), meta.clone());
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
    old_go_ownership_meta: BTreeMap<String, crate::ir::GoFileOwnershipMeta>,
    old_nodes: BTreeMap<String, std::sync::Arc<IrNode>>,
    old_edges: Vec<std::sync::Arc<IrEdge>>,
    old_forward_deps: BTreeMap<String, BTreeSet<String>>,
    old_unresolved_refs: Vec<std::sync::Arc<UnresolvedReference>>,
    old_waiters: BTreeMap<String, BTreeSet<String>>,
    touched_waiter_keys: BTreeSet<String>,
    inserted_files: Vec<String>,
    inserted_go_ownership_meta: Vec<String>,
    inserted_node_keys: Vec<String>,
    inserted_edges: Vec<std::sync::Arc<IrEdge>>,
    inserted_forward_deps: Vec<String>,
    inserted_unresolved_refs: Vec<std::sync::Arc<UnresolvedReference>>,
}

impl GraphDeltaUndoLog {
    fn rollback(self, graph: &mut GraphIr) {
        for f in &self.inserted_files {
            graph.files.remove(f);
        }
        for f in &self.inserted_go_ownership_meta {
            graph.go_file_ownership_meta.remove(f);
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
        graph
            .go_file_ownership_meta
            .extend(self.old_go_ownership_meta);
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
        old_go_ownership_meta: BTreeMap::new(),
        old_nodes: BTreeMap::new(),
        old_edges: Vec::new(),
        old_forward_deps: BTreeMap::new(),
        old_unresolved_refs: Vec::new(),
        old_waiters: BTreeMap::new(),
        touched_waiter_keys: BTreeSet::new(),
        inserted_files: Vec::new(),
        inserted_go_ownership_meta: Vec::new(),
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
        if let Some(old_m) = graph.go_file_ownership_meta.remove(f) {
            undo.old_go_ownership_meta.insert(f.clone(), old_m);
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
        if let Some(meta) = part.go_file_ownership_meta.get(f) {
            if graph.go_file_ownership_meta.contains_key(f) {
                ownership_ok = false;
            } else {
                graph
                    .go_file_ownership_meta
                    .insert(f.clone(), meta.clone());
                undo.inserted_go_ownership_meta.push(f.clone());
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
    undo: &GraphDeltaUndoLog,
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
            if graph.go_file_ownership_meta.contains_key(f) && summary.capability.language != "go" {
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
                {
                    return false;
                }
                let Some(dst_node) = graph.nodes.get(&e.dst) else {
                    return false;
                };
                if e.confidence == Confidence::Extracted
                    && dst_node.identity_stability == IrIdentityStability::SnapshotOrdinalOnly
                {
                    return false;
                }
            }
            if let Some(fwd) = graph.dependencies.forward_deps.get(f) {
                for dep in fwd {
                    if dep == f
                        || !graph.files.contains_key(dep)
                        || !graph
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
                    if rev == f
                        || !graph.files.contains_key(rev)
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
            if graph.go_file_ownership_meta.contains_key(f) {
                return false;
            }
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

    // If any touched file lost a previously existing node or downgraded a node's
    // stability from DurableCanonical -> SnapshotOrdinalOnly, verify all outgoing edges
    // of untouched reverse-dependent files so neither dangling targets nor Extracted
    // edges to newly ordinal targets can slip past the fast-delta validator.
    let mut files_to_recheck_reverse_deps: BTreeSet<&str> = BTreeSet::new();
    for (k, old_node) in &undo.old_nodes {
        match graph.nodes.get(k) {
            None => {
                files_to_recheck_reverse_deps.insert(old_node.file_path.as_str());
            }
            Some(new_node)
                if old_node.identity_stability == IrIdentityStability::DurableCanonical
                    && new_node.identity_stability == IrIdentityStability::SnapshotOrdinalOnly =>
            {
                files_to_recheck_reverse_deps.insert(old_node.file_path.as_str());
            }
            Some(_) => {}
        }
    }
    let mut checked_untouched_sources: BTreeSet<&str> = BTreeSet::new();
    for f in files_to_recheck_reverse_deps {
        if let Some(revs) = graph.dependencies.reverse_deps.get(f) {
            for rev in revs {
                if touched.contains(rev) || !checked_untouched_sources.insert(rev.as_str()) {
                    continue;
                }
                let r_prefix = format!("{rev}::");
                let r_low = edge_range_lower(&r_prefix);
                for e in graph.edges.range(r_low..) {
                    if !e.src.starts_with(&r_prefix) {
                        break;
                    }
                    let Some(dst_node) = graph.nodes.get(&e.dst) else {
                        return false;
                    };
                    if e.confidence == Confidence::Extracted
                        && dst_node.identity_stability == IrIdentityStability::SnapshotOrdinalOnly
                    {
                        return false;
                    }
                }
            }
        }
    }

    for wk in &undo.touched_waiter_keys {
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

#[allow(clippy::too_many_arguments)]
fn stage_and_verify_single_partition_delta<F>(
    ws_graph: &mut GraphIr,
    ns: &str,
    next_part: &GraphIr,
    report: &IncrementalUpdateReport,
    other_parts: &[(&str, &GraphIr)],
    post_merge_check: F,
    outcome: &mut FastDeltaOutcome,
    full_merge_outcome: &mut FullMergeOutcome,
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
    *full_merge_outcome = FullMergeOutcome::NotExecuted;

    if fast_delta_preconditions_met(ws_graph, ns, next_part, report, other_parts, &touched) {
        let (undo, ownership_ok) = stage_partition_delta_with_undo(ws_graph, ns, next_part, &touched);
        let mut exp_files = 0usize;
        let mut exp_go_meta = 0usize;
        let mut exp_nodes = 0usize;
        let mut exp_edges = 0usize;
        let mut exp_unres = 0usize;
        let mut exp_fwd = 0usize;
        let mut exp_rev = 0usize;
        let mut exp_waiters = 0usize;
        for (_, g) in &all_parts {
            exp_files += g.files.len();
            exp_go_meta += g.go_file_ownership_meta.len();
            exp_nodes += g.nodes.len();
            exp_edges += g.edges.len();
            exp_unres += g.unresolved_references.len();
            exp_fwd += g.dependencies.forward_deps.len();
            exp_rev += g.dependencies.reverse_deps.len();
            exp_waiters += g.dependencies.unresolved_module_waiters.len();
        }

        let sums_match = ws_graph.files.len() == exp_files
            && ws_graph.go_file_ownership_meta.len() == exp_go_meta
            && ws_graph.nodes.len() == exp_nodes
            && ws_graph.edges.len() == exp_edges
            && ws_graph.unresolved_references.len() == exp_unres
            && ws_graph.dependencies.forward_deps.len() == exp_fwd
            && ws_graph.dependencies.reverse_deps.len() == exp_rev
            && ws_graph.dependencies.unresolved_module_waiters.len() == exp_waiters;

        if ownership_ok
            && sums_match
            && validate_touched_slice_invariants(ws_graph, &touched, &undo)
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
    if let Err(err) = post_merge_check(&merged) {
        *full_merge_outcome = FullMergeOutcome::PostCheckRollback;
        return Err(err);
    }
    *ws_graph = merged;
    *full_merge_outcome = FullMergeOutcome::Committed;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum DirtyWorkspaceError {
    #[error(transparent)]
    Invariant(#[from] IrInvariantError),
    #[error(transparent)]
    Resource(#[from] crate::resource::ResourceBudgetError),
}

struct OverlayBuild<'a> {
    #[cfg(feature = "lang-python")]
    python_output: Option<crate::resource::AdmissionGuard>,
    #[cfg(any(feature = "lang-go", feature = "lang-python"))]
    governor: &'a crate::resource::ResourceGovernor,
    #[cfg(not(any(feature = "lang-go", feature = "lang-python")))]
    _governor: &'a crate::resource::ResourceGovernor,
    #[cfg(feature = "lang-go")]
    go_waiters: Option<crate::go_ir::GoPartitionWaiters>,
}

#[allow(dead_code)]
pub(crate) struct DirtyWorkspace {
    pub(crate) ir: GraphIr,
    #[cfg(feature = "lang-python")]
    pub(crate) python_output: Option<crate::resource::AdmissionGuard>,
    #[cfg(feature = "lang-go")]
    pub(crate) go_waiters: Option<crate::go_ir::GoWorkspaceWaiters>,
}

#[allow(dead_code)] // Only TS/JS, Rust and Go project workspace manifests here.
fn copy_overlay_manifest_projection(
    manifests: &BTreeMap<String, Vec<u8>>,
    includes: fn(&str) -> bool,
) -> Result<BTreeMap<String, Vec<u8>>, crate::resource::ResourceBudgetError> {
    let mut selected = BTreeMap::new();
    for (path, content) in manifests {
        if includes(path) {
            let (path, content) = copy_overlay_workspace_input(
                path, content, "manifest-projection-path", "manifest-projection-content",
            )?;
            selected.insert(path, content);
        }
    }
    Ok(selected)
}

/// Exact path and content copies in the overlay's pre-admitted routing
/// stage. The map blocks are still covered by the legacy builder plan.
fn copy_overlay_workspace_input(
    path: &str, bytes: &[u8], key_site: &'static str, bytes_site: &'static str,
) -> Result<(String, Vec<u8>), crate::resource::ResourceBudgetError> {
    use crate::resource::allocate_admitted_vec;
    const PHASE: &str = "dirty-overlay";
    let mut key = allocate_admitted_vec(path.len(), PHASE, key_site)?;
    key.extend(path.bytes().map(|byte| if byte == b'\\' { b'/' } else { byte }));
    let mut key = String::from_utf8(key).expect("ASCII separator normalization preserves UTF-8");
    let leading = key.len() - key.trim_start_matches("./").len();
    key.drain(..leading);
    let mut value = allocate_admitted_vec(bytes.len(), PHASE, bytes_site)?;
    value.extend_from_slice(bytes);
    Ok((key, value))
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
        Self::build_full_from_map_with_manifests_and_c_rejected_headers(
            sources,
            manifests,
            &BTreeSet::new(),
        )
    }

    pub(crate) fn build_full_from_map_with_manifests_and_c_rejected_headers(
        sources: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
        c_rejected_header_paths: &BTreeSet<String>,
    ) -> Result<Self, IrInvariantError> {
        Self::build_full_from_map_with_manifests_and_cc_rejected_headers(
            sources,
            manifests,
            c_rejected_header_paths,
            &BTreeSet::new(),
        )
    }

    pub(crate) fn build_full_from_map_with_manifests_and_cc_rejected_headers(
        sources: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
        c_rejected_header_paths: &BTreeSet<String>,
        cpp_rejected_header_paths: &BTreeSet<String>,
    ) -> Result<Self, IrInvariantError> {
        Self::build_full_from_map_with_manifests_and_inventories(
            sources,
            manifests,
            c_rejected_header_paths,
            cpp_rejected_header_paths,
            &KotlinPhysicalInventory::default(),
        )
    }

    /// Documented test-harness wrapper (`#[doc(hidden)]`) for Phase 2C.1 Level 1
    /// map-based authoritative Kotlin inventory construction (`build_full_from_map_with_manifests_and_inventories`).
    /// Only exposes existing `pub(crate)` authoritative construction to integration tests in `tests/`.
    #[doc(hidden)]
    pub fn build_full_from_map_with_kotlin_inventory_for_test(
        sources: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
        kotlin_inventory: &KotlinPhysicalInventory,
    ) -> Result<Self, IrInvariantError> {
        Self::build_full_from_map_with_manifests_and_inventories(
            sources,
            manifests,
            &BTreeSet::new(),
            &BTreeSet::new(),
            kotlin_inventory,
        )
    }

    /// Documented test-harness wrapper (`#[doc(hidden)]`) for Phase 2C.1 Level 1
    /// incremental updates carrying an explicit `Option<&KotlinPhysicalInventory>` delta (`apply_changes_with_inventories`).
    #[doc(hidden)]
    pub fn apply_changes_with_kotlin_inventory_for_test(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_files: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        next_kotlin_inventory: Option<&KotlinPhysicalInventory>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        self.apply_changes_with_inventories(
            updated_sources,
            removed_files,
            updated_manifests,
            removed_manifests,
            None,
            None,
            next_kotlin_inventory,
        )
    }

    /// Documented test-harness wrapper (`#[doc(hidden)]`) for Phase 2C.1 Level 1
    /// M10a/M10b transactional rollback tests (`apply_changes_internal` with explicit `next_kotlin_inventory` and `post_merge_check`).
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn apply_changes_with_kotlin_inventory_and_post_check_for_test<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_files: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        next_kotlin_inventory: Option<&KotlinPhysicalInventory>,
        post_merge_check: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr) -> Result<(), IrInvariantError>,
    {
        self.apply_changes_internal(
            updated_sources,
            removed_files,
            updated_manifests,
            removed_manifests,
            None,
            None,
            next_kotlin_inventory,
            None,
            post_merge_check,
        )
    }

    /// Documented test-harness accessor (`#[doc(hidden)]`) returning
    /// `(kotlin_inventory, kotlin_inventory_known, has_kotlin_partition)` for M9/M10 assertions.
    #[doc(hidden)]
    pub fn kotlin_inventory_state_for_test(&self) -> (&KotlinPhysicalInventory, bool, bool) {
        (
            &self.kotlin_inventory,
            self.kotlin_inventory_known,
            self.slots[PartitionKind::Kotlin.slot_idx()].is_some(),
        )
    }

    /// Documented test-harness wrapper (`#[doc(hidden)]`) for Phase 2C.2 Level 1
    /// map-based authoritative Swift inventory construction (`build_full_from_map_with_manifests_and_all_inventories`).
    /// Only exposes existing `pub(crate)` authoritative construction to integration tests in `tests/`.
    #[doc(hidden)]
    pub fn build_full_from_map_with_swift_inventory_for_test(
        sources: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
        swift_inventory: &SwiftPhysicalInventory,
    ) -> Result<Self, IrInvariantError> {
        Self::build_full_from_map_with_manifests_and_all_inventories(
            sources,
            manifests,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &KotlinPhysicalInventory::default(),
            swift_inventory,
        )
    }

    /// Documented test-harness wrapper (`#[doc(hidden)]`) for Phase 2C.2 Level 1
    /// incremental updates carrying an explicit `Option<&SwiftPhysicalInventory>` delta (`apply_changes_with_all_inventories`).
    #[doc(hidden)]
    pub fn apply_changes_with_swift_inventory_for_test(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_files: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        next_swift_inventory: Option<&SwiftPhysicalInventory>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        self.apply_changes_with_all_inventories(
            updated_sources,
            removed_files,
            updated_manifests,
            removed_manifests,
            None,
            None,
            None,
            next_swift_inventory,
        )
    }

    /// Documented test-harness wrapper (`#[doc(hidden)]`) for Phase 2C.2 Level 1
    /// RB-01..RB-04 transactional rollback tests (`apply_changes_internal` with explicit `next_swift_inventory` and `post_merge_check`).
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn apply_changes_with_swift_inventory_and_post_check_for_test<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_files: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        next_swift_inventory: Option<&SwiftPhysicalInventory>,
        post_merge_check: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr) -> Result<(), IrInvariantError>,
    {
        self.apply_changes_internal(
            updated_sources,
            removed_files,
            updated_manifests,
            removed_manifests,
            None,
            None,
            None,
            next_swift_inventory,
            post_merge_check,
        )
    }

    /// Documented test-harness accessor (`#[doc(hidden)]`) returning
    /// `(swift_inventory, swift_inventory_known, has_swift_partition)` for SW-M07/RB assertions.
    #[doc(hidden)]
    pub fn swift_inventory_state_for_test(&self) -> (&SwiftPhysicalInventory, bool, bool) {
        (
            &self.swift_inventory,
            self.swift_inventory_known,
            self.slots[PartitionKind::Swift.slot_idx()].is_some(),
        )
    }

    /// Documented test-harness accessor (`#[doc(hidden)]`) indicating whether the most recent
    /// `apply_changes_*` call entered the fast-delta path and rolled back in `post_merge_check` (M10a).
    #[doc(hidden)]
    pub fn last_fast_delta_post_check_rollback_for_test(&self) -> bool {
        self.last_apply_fast_delta_outcome == FastDeltaOutcome::PostCheckRollback
    }

    /// Documented read-only test-harness accessor (`#[doc(hidden)]`) observing the actual
    /// `FastDeltaOutcome` recorded by the most recent `apply_changes_*` transaction (`SW-C-R03`).
    #[doc(hidden)]
    pub fn last_apply_fast_delta_outcome_for_test(&self) -> FastDeltaOutcome {
        self.last_apply_fast_delta_outcome
    }

    /// Documented read-only test-harness accessor (`#[doc(hidden)]`) observing the actual
    /// `FullMergeOutcome` recorded by the most recent `apply_changes_*` transaction (`SW-C-R03`).
    #[doc(hidden)]
    pub fn last_apply_full_merge_outcome_for_test(&self) -> FullMergeOutcome {
        self.last_apply_full_merge_outcome
    }

    /// Documented read-only test-harness accessor (`#[doc(hidden)]`) exposing the retained
    /// Swift partition `GraphIr` without altering production state (`SW-C-R03`).
    #[doc(hidden)]
    pub fn swift_partition_graph_for_test(&self) -> Option<&GraphIr> {
        self.slots[PartitionKind::Swift.slot_idx()]
            .as_ref()
            .map(LanguagePartition::graph)
    }

    /// Documented test-harness accessor (`#[doc(hidden)]`) returning the live retained manifests map
    /// for rollback verification (M10a/M10b).
    #[doc(hidden)]
    pub fn manifests_for_test(&self) -> &BTreeMap<String, Vec<u8>> {
        self.cached_manifests()
    }

    /// Documented test-harness accessor (`#[doc(hidden)]`) returning the cached content BLAKE3 digest map.
    #[doc(hidden)]
    pub fn cached_file_digests_for_test(&self) -> BTreeMap<String, String> {
        self.cached_file_digests()
    }

    pub(crate) fn build_full_from_map_with_manifests_and_inventories(
        sources: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
        c_rejected_header_paths: &BTreeSet<String>,
        cpp_rejected_header_paths: &BTreeSet<String>,
        kotlin_inventory: &KotlinPhysicalInventory,
    ) -> Result<Self, IrInvariantError> {
        Self::build_full_from_map_with_manifests_and_all_inventories(
            sources,
            manifests,
            c_rejected_header_paths,
            cpp_rejected_header_paths,
            kotlin_inventory,
            &SwiftPhysicalInventory::default(),
        )
    }

    pub(crate) fn build_full_from_map_with_manifests_and_all_inventories(
        sources: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
        c_rejected_header_paths: &BTreeSet<String>,
        cpp_rejected_header_paths: &BTreeSet<String>,
        kotlin_inventory: &KotlinPhysicalInventory,
        swift_inventory: &SwiftPhysicalInventory,
    ) -> Result<Self, IrInvariantError> {
        let result = Self::build_workspace(
            sources,
            manifests,
            c_rejected_header_paths,
            cpp_rejected_header_paths,
            kotlin_inventory,
            swift_inventory,
            None,
        );
        result.map_err(|error| match error {
            DirtyWorkspaceError::Invariant(error) => error,
            DirtyWorkspaceError::Resource(_) => unreachable!("ordinary workspace has no overlay admission"),
        })
    }

    #[allow(dead_code)]
    pub(crate) fn build_dirty_workspace(
        sources: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
        governor: &crate::resource::ResourceGovernor,
    ) -> Result<DirtyWorkspace, DirtyWorkspaceError> {
        let mut overlay = OverlayBuild {
            #[cfg(any(feature = "lang-go", feature = "lang-python"))]
            governor,
            #[cfg(not(any(feature = "lang-go", feature = "lang-python")))]
            _governor: governor,
            #[cfg(feature = "lang-python")]
            python_output: None,
            #[cfg(feature = "lang-go")]
            go_waiters: None,
        };
        let ir = Self::build_workspace(
            sources,
            manifests,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &KotlinPhysicalInventory::default(),
            &SwiftPhysicalInventory::default(),
            Some(&mut overlay),
        )?.into_graph();
        #[cfg(feature = "lang-go")]
        let go_waiters = overlay.go_waiters.map(|rows| rows.into_workspace(&ir, governor)).transpose()?;
        Ok(DirtyWorkspace {
            ir,
            #[cfg(feature = "lang-python")]
            python_output: overlay.python_output,
            #[cfg(feature = "lang-go")]
            go_waiters,
        })
    }

    fn build_workspace(
        sources: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
        c_rejected_header_paths: &BTreeSet<String>,
        cpp_rejected_header_paths: &BTreeSet<String>,
        kotlin_inventory: &KotlinPhysicalInventory,
        swift_inventory: &SwiftPhysicalInventory,
        #[allow(unused_mut)] mut overlay: Option<&mut OverlayBuild<'_>>,
    ) -> Result<Self, DirtyWorkspaceError> {
        let mut norm_manifests = BTreeMap::new();
        for (rel, bytes) in manifests {
            let (path, content) = if overlay.is_some() {
                copy_overlay_workspace_input(rel, bytes, "manifest-path", "manifest-content")?
            } else {
                (normalize_ws_rel_path(rel), bytes.clone())
            };
            norm_manifests.insert(path, content);
        }

        let mut per_part_sources: [BTreeMap<String, Vec<u8>>; PARTITION_SLOTS] = Default::default();
        for (raw_rel, bytes) in sources {
            if overlay.is_some() {
                // Dirty changes already carry normalized paths. Classify
                // before copying so unsupported input does not allocate.
                if let Some(kind) = PartitionKind::for_source(raw_rel) {
                    let (path, content) = copy_overlay_workspace_input(
                        raw_rel, bytes, "routed-source-path", "routed-source-content",
                    )?;
                    per_part_sources[kind.slot_idx()].insert(path, content);
                }
            } else {
                let rel = normalize_ws_rel_path(raw_rel);
                if let Some(kind) = PartitionKind::for_source(&rel) {
                    per_part_sources[kind.slot_idx()].insert(rel, bytes.clone());
                }
            }
        }

        #[allow(unused_mut)]
        let mut norm_c_rejected = BTreeSet::new();
        #[cfg(feature = "lang-c")]
        {
            for raw_rej in c_rejected_header_paths {
                let rel = normalize_ws_rel_path(raw_rej);
                if crate::scanner::is_c_header_path(&rel)
                    && !per_part_sources[PartitionKind::C.slot_idx()]
                        .get(&rel)
                        .is_some_and(|b| crate::scanner::is_c_source_admitted(&rel, b))
                {
                    norm_c_rejected.insert(rel);
                }
            }
            for (rel, bytes) in &per_part_sources[PartitionKind::C.slot_idx()] {
                if crate::scanner::is_c_header_path(rel)
                    && !crate::scanner::is_c_source_admitted(rel, bytes)
                {
                    norm_c_rejected.insert(rel.clone());
                }
            }
        }
        #[cfg(not(feature = "lang-c"))]
        let _ = c_rejected_header_paths;

        #[allow(unused_mut)]
        let mut norm_cpp_rejected = BTreeSet::new();
        #[cfg(feature = "lang-cpp")]
        {
            for raw_rej in cpp_rejected_header_paths {
                let rel = normalize_ws_rel_path(raw_rej);
                if crate::scanner::is_cpp_header_path(&rel)
                    && !per_part_sources[PartitionKind::Cpp.slot_idx()]
                        .get(&rel)
                        .is_some_and(|b| crate::scanner::is_cpp_source_admitted(&rel, b))
                {
                    norm_cpp_rejected.insert(rel);
                }
            }
            for (rel, bytes) in &per_part_sources[PartitionKind::Cpp.slot_idx()] {
                if crate::scanner::is_cpp_header_path(rel)
                    && !crate::scanner::is_cpp_source_admitted(rel, bytes)
                {
                    norm_cpp_rejected.insert(rel.clone());
                }
            }
        }
        #[cfg(not(feature = "lang-cpp"))]
        let _ = cpp_rejected_header_paths;

        #[allow(unused_mut)]
        let mut norm_kotlin_inventory = KotlinPhysicalInventory::default();
        #[cfg(feature = "lang-kotlin")]
        {
            for raw_rej in &kotlin_inventory.rejected_kt_paths {
                let rel = normalize_ws_rel_path(raw_rej);
                if crate::scanner::is_kotlin_candidate_path(&rel)
                    && !per_part_sources[PartitionKind::Kotlin.slot_idx()]
                        .get(&rel)
                        .is_some_and(|b| crate::scanner::is_kotlin_source_admitted(&rel, b))
                {
                    norm_kotlin_inventory.rejected_kt_paths.insert(rel);
                }
            }
            for (rel, bytes) in &per_part_sources[PartitionKind::Kotlin.slot_idx()] {
                if crate::scanner::is_kotlin_candidate_path(rel)
                    && !crate::scanner::is_kotlin_source_admitted(rel, bytes)
                {
                    norm_kotlin_inventory.rejected_kt_paths.insert(rel.clone());
                }
            }
            for raw_java in &kotlin_inventory.colocated_java_paths {
                let rel = normalize_ws_rel_path(raw_java);
                if rel.ends_with(".java") {
                    norm_kotlin_inventory.colocated_java_paths.insert(rel);
                }
            }
            for rel in per_part_sources[PartitionKind::Java.slot_idx()].keys() {
                if rel.ends_with(".java") {
                    norm_kotlin_inventory.colocated_java_paths.insert(rel.clone());
                }
            }
        }
        #[cfg(not(feature = "lang-kotlin"))]
        let _ = kotlin_inventory;

        #[allow(unused_mut)]
        let mut norm_swift_inventory = SwiftPhysicalInventory::default();
        #[cfg(feature = "lang-swift")]
        {
            for raw_rej in &swift_inventory.rejected_swift_paths {
                let rel = normalize_ws_rel_path(raw_rej);
                if crate::scanner::is_swift_candidate_path(&rel)
                    && !per_part_sources[PartitionKind::Swift.slot_idx()]
                        .get(&rel)
                        .is_some_and(|b| crate::scanner::is_swift_source_admitted(&rel, b))
                {
                    norm_swift_inventory.rejected_swift_paths.insert(rel);
                }
            }
            for (rel, bytes) in &per_part_sources[PartitionKind::Swift.slot_idx()] {
                if crate::scanner::is_swift_candidate_path(rel)
                    && !crate::scanner::is_swift_source_admitted(rel, bytes)
                {
                    norm_swift_inventory.rejected_swift_paths.insert(rel.clone());
                }
            }
        }
        #[cfg(not(feature = "lang-swift"))]
        let _ = swift_inventory;

        let mut slots: [Option<PartitionInstance>; PARTITION_SLOTS] = Default::default();
        for kind in PartitionKind::ALL {
            let idx = kind.slot_idx();
            #[cfg(feature = "lang-go")]
            if let Some(overlay) = overlay.as_deref_mut()
                .filter(|_| kind == PartitionKind::Go && !per_part_sources[idx].is_empty())
            {
                let manifests = copy_overlay_manifest_projection(&norm_manifests, is_go_manifest_file)?;
                let (builder, waiters) = GoGraphBuilder::build_dirty_partition(
                    &per_part_sources[idx], &manifests, overlay.governor,
                ).map_err(|error| match error {
                    crate::go_ir::GoOverlayBuildError::Invariant(error) => DirtyWorkspaceError::Invariant(error),
                    crate::go_ir::GoOverlayBuildError::Resource(error) => DirtyWorkspaceError::Resource(error),
                })?;
                slots[idx] = Some(PartitionInstance::Go(Box::new(builder)));
                overlay.go_waiters = Some(waiters);
                continue;
            }
            #[cfg(feature = "lang-python")]
            if let Some(overlay) = overlay.as_deref_mut()
                .filter(|_| kind == PartitionKind::Python && !per_part_sources[idx].is_empty())
            {
                let (builder, python_output) = PythonGraphBuilder::build_dirty_partition(
                    &per_part_sources[idx], overlay.governor,
                ).map_err(|error| match error {
                    crate::python_ir::PythonOverlayBuildError::Invariant(error) => DirtyWorkspaceError::Invariant(error),
                    crate::python_ir::PythonOverlayBuildError::Resource(error) => DirtyWorkspaceError::Resource(error),
                })?;
                slots[idx] = Some(PartitionInstance::Python(builder));
                overlay.python_output = python_output;
                continue;
            }
            slots[idx] = build_partition_from_sources_with_inventories(
                kind,
                &per_part_sources[idx],
                &norm_manifests,
                &norm_c_rejected,
                &norm_cpp_rejected,
                &norm_kotlin_inventory,
                &norm_swift_inventory,
                overlay.is_some(),
            )?;
        }

        let mut parts: Vec<(&str, &GraphIr)> = Vec::new();
        for kind in PartitionKind::ALL {
            if let Some(ref b) = slots[kind.slot_idx()] {
                parts.push((kind.waiter_ns(), b.graph()));
            }
        }

        let graph = merge_graph_irs(&parts)?;
        Ok(Self {
            graph,
            manifests: norm_manifests,
            slots,
            c_rejected_header_paths: norm_c_rejected,
            c_rejected_inventory_known: true,
            cpp_rejected_header_paths: norm_cpp_rejected,
            cpp_rejected_inventory_known: true,
            kotlin_inventory: norm_kotlin_inventory,
            kotlin_inventory_known: true,
            swift_inventory: norm_swift_inventory,
            swift_inventory_known: true,
            last_apply_fast_delta_outcome: FastDeltaOutcome::NotAttempted,
            last_apply_full_merge_outcome: FullMergeOutcome::NotExecuted,
        })
    }

    pub fn build_full_from_dir(root: &Path) -> Result<Self, std::io::Error> {
        let mut sources = BTreeMap::new();
        let mut manifests = BTreeMap::new();
        let mut c_rejected_header_paths = BTreeSet::new();
        let mut cpp_rejected_header_paths = BTreeSet::new();
        let mut kotlin_inventory = KotlinPhysicalInventory::default();
        let mut swift_inventory = SwiftPhysicalInventory::default();
        #[allow(clippy::too_many_arguments)]
        fn walk(
            base: &Path,
            dir: &Path,
            suppress_go: bool,
            suppress_java: bool,
            suppress_csharp: bool,
            suppress_c: bool,
            suppress_cpp: bool,
            suppress_kotlin: bool,
            suppress_swift: bool,
            sources: &mut BTreeMap<String, Vec<u8>>,
            manifests: &mut BTreeMap<String, Vec<u8>>,
            c_rejected_header_paths: &mut BTreeSet<String>,
            cpp_rejected_header_paths: &mut BTreeSet<String>,
            kotlin_inventory: &mut KotlinPhysicalInventory,
            swift_inventory: &mut SwiftPhysicalInventory,
        ) -> Result<(), std::io::Error> {
            let dir_has_go_mod = cfg!(feature = "lang-go") && dir.join("go.mod").is_file();
            let dir_has_csproj = cfg!(feature = "lang-csharp")
                && std::fs::read_dir(dir)?
                    .filter_map(|e| e.ok())
                    .any(|e| {
                        let p = e.path();
                        p.is_file()
                            && p.file_name()
                                .and_then(|s| s.to_str())
                                .is_some_and(has_csproj_filename)
                    });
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
                        let child_suppress_go = suppress_go
                            || (dir_has_go_mod
                                && nstr.as_ref() == "vendor"
                                && p.join("modules.txt").is_file());
                        let child_suppress_java = suppress_java || nstr.as_ref() == ".gradle";
                        let child_suppress_csharp = suppress_csharp
                            || (dir_has_csproj && matches!(nstr.as_ref(), "bin" | "obj"));
                        let child_suppress_c = suppress_c || nstr.starts_with("cmake-build-");
                        let child_suppress_cpp = suppress_cpp || nstr.starts_with("cmake-build-");
                        let child_suppress_kotlin = suppress_kotlin || nstr.as_ref() == ".gradle";
                        let child_suppress_swift =
                            suppress_swift || matches!(nstr.as_ref(), ".build" | ".swiftpm");
                        walk(
                            base,
                            &p,
                            child_suppress_go,
                            child_suppress_java,
                            child_suppress_csharp,
                            child_suppress_c,
                            child_suppress_cpp,
                            child_suppress_kotlin,
                            child_suppress_swift,
                            sources,
                            manifests,
                            c_rejected_header_paths,
                            cpp_rejected_header_paths,
                            kotlin_inventory,
                            swift_inventory,
                        )?;
                    }
                } else if p.is_file() {
                    let rel = p
                        .strip_prefix(base)
                        .unwrap_or(&p)
                        .to_string_lossy()
                        .replace('\\', "/");
                    if let Some(mpk) = PartitionKind::for_manifest(&rel) {
                        #[cfg(feature = "lang-csharp")]
                        if suppress_csharp && mpk == PartitionKind::CSharp {
                            continue;
                        }
                        let _ = mpk;
                        manifests.insert(rel, std::fs::read(&p)?);
                    } else if let Some(pk) = PartitionKind::for_source(&rel) {
                        #[cfg(feature = "lang-go")]
                        if suppress_go && pk == PartitionKind::Go {
                            continue;
                        }
                        #[cfg(feature = "lang-java")]
                        if suppress_java && pk == PartitionKind::Java {
                            continue;
                        }
                        #[cfg(feature = "lang-csharp")]
                        if suppress_csharp && pk == PartitionKind::CSharp {
                            continue;
                        }
                        #[cfg(feature = "lang-c")]
                        if suppress_c && pk == PartitionKind::C {
                            continue;
                        }
                        #[cfg(feature = "lang-cpp")]
                        if suppress_cpp && pk == PartitionKind::Cpp {
                            continue;
                        }
                        #[cfg(feature = "lang-kotlin")]
                        if !suppress_kotlin && rel.ends_with(".java") {
                            kotlin_inventory.colocated_java_paths.insert(rel.clone());
                        }
                        #[cfg(feature = "lang-kotlin")]
                        if suppress_kotlin && pk == PartitionKind::Kotlin {
                            continue;
                        }
                        #[cfg(feature = "lang-swift")]
                        if suppress_swift && pk == PartitionKind::Swift {
                            continue;
                        }
                        let bytes = std::fs::read(&p)?;
                        if pk == PartitionKind::Bash
                            && !crate::scanner::is_bash_source_admitted(&rel, &bytes)
                        {
                            continue;
                        }
                        if pk == PartitionKind::C
                            && !crate::scanner::is_c_source_admitted(&rel, &bytes)
                        {
                            if crate::scanner::is_c_header_path(&rel) {
                                c_rejected_header_paths.insert(rel);
                            }
                            continue;
                        }
                        if pk == PartitionKind::Cpp
                            && !crate::scanner::is_cpp_source_admitted(&rel, &bytes)
                        {
                            if crate::scanner::is_cpp_header_path(&rel) {
                                cpp_rejected_header_paths.insert(rel);
                            }
                            continue;
                        }
                        if pk == PartitionKind::Kotlin
                            && !crate::scanner::is_kotlin_source_admitted(&rel, &bytes)
                        {
                            kotlin_inventory.rejected_kt_paths.insert(rel);
                            continue;
                        }
                        if pk == PartitionKind::Swift
                            && !crate::scanner::is_swift_source_admitted(&rel, &bytes)
                        {
                            swift_inventory.rejected_swift_paths.insert(rel);
                            continue;
                        }
                        let _ = pk;
                        sources.insert(rel, bytes);
                    }
                }
            }
            Ok(())
        }
        walk(
            root,
            root,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            &mut sources,
            &mut manifests,
            &mut c_rejected_header_paths,
            &mut cpp_rejected_header_paths,
            &mut kotlin_inventory,
            &mut swift_inventory,
        )?;
        Self::build_full_from_map_with_manifests_and_all_inventories(
            &sources,
            &manifests,
            &c_rejected_header_paths,
            &cpp_rejected_header_paths,
            &kotlin_inventory,
            &swift_inventory,
        )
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
            None,
            None,
            None,
            None,
            |_| Ok(()),
        )
    }

    #[allow(dead_code)]
    pub(crate) fn apply_changes_with_cc_rejected_headers(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        next_c_rejected_headers: Option<&BTreeSet<String>>,
        next_cpp_rejected_headers: Option<&BTreeSet<String>>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        self.apply_changes_internal(
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
            next_c_rejected_headers,
            next_cpp_rejected_headers,
            None,
            None,
            |_| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments, dead_code)]
    pub(crate) fn apply_changes_with_inventories(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        next_c_rejected_headers: Option<&BTreeSet<String>>,
        next_cpp_rejected_headers: Option<&BTreeSet<String>>,
        next_kotlin_inventory: Option<&KotlinPhysicalInventory>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        self.apply_changes_internal(
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
            next_c_rejected_headers,
            next_cpp_rejected_headers,
            next_kotlin_inventory,
            None,
            |_| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_changes_with_all_inventories(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        next_c_rejected_headers: Option<&BTreeSet<String>>,
        next_cpp_rejected_headers: Option<&BTreeSet<String>>,
        next_kotlin_inventory: Option<&KotlinPhysicalInventory>,
        next_swift_inventory: Option<&SwiftPhysicalInventory>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        self.apply_changes_internal(
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
            next_c_rejected_headers,
            next_cpp_rejected_headers,
            next_kotlin_inventory,
            next_swift_inventory,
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
            None,
            None,
            None,
            None,
            post_check,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_changes_internal<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        next_c_rejected_headers: Option<&BTreeSet<String>>,
        next_cpp_rejected_headers: Option<&BTreeSet<String>>,
        next_kotlin_inventory: Option<&KotlinPhysicalInventory>,
        next_swift_inventory: Option<&SwiftPhysicalInventory>,
        post_merge_check: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr) -> Result<(), IrInvariantError>,
    {
        self.last_apply_fast_delta_outcome = FastDeltaOutcome::NotAttempted;
        self.last_apply_full_merge_outcome = FullMergeOutcome::NotExecuted;
        let mut combined = IncrementalUpdateReport::default();

        let mut upd_manifests: [BTreeMap<String, Vec<u8>>; PARTITION_SLOTS] = Default::default();
        let mut rem_manifests: [BTreeSet<String>; PARTITION_SLOTS] = Default::default();
        let mut manifest_changed = [false; PARTITION_SLOTS];

        let mut next_manifests = if updated_manifests.is_empty() && removed_manifests.is_empty() {
            None
        } else {
            let mut nm = self.manifests.clone();
            for raw_p in removed_manifests {
                let p = normalize_ws_rel_path(raw_p);
                if nm.remove(&p).is_some() {
                    if let Some(kind) = PartitionKind::for_manifest(&p) {
                        let idx = kind.slot_idx();
                        manifest_changed[idx] = true;
                        rem_manifests[idx].insert(p);
                    }
                }
            }
            for (raw_p, bytes) in updated_manifests {
                let p = normalize_ws_rel_path(raw_p);
                let changed = nm.get(&p) != Some(bytes);
                if let Some(kind) = PartitionKind::for_manifest(&p) {
                    nm.insert(p.clone(), bytes.clone());
                    if changed {
                        let idx = kind.slot_idx();
                        manifest_changed[idx] = true;
                        upd_manifests[idx].insert(p, bytes.clone());
                    }
                }
            }
            Some(nm)
        };

        let mut upd_sources: [BTreeMap<String, Vec<u8>>; PARTITION_SLOTS] = Default::default();
        let mut rem_sources: [BTreeSet<String>; PARTITION_SLOTS] = Default::default();
        let mut has_enabled_upd = [false; PARTITION_SLOTS];

        for (raw_k, v) in updated_sources {
            let k = normalize_ws_rel_path(raw_k);
            if let Some(kind) = PartitionKind::for_source(&k) {
                let idx = kind.slot_idx();
                if kind.is_enabled_source(&k) {
                    has_enabled_upd[idx] = true;
                }
                upd_sources[idx].insert(k, v.clone());
            }
        }
        for raw_k in removed_sources {
            let k = normalize_ws_rel_path(raw_k);
            if let Some(kind) = PartitionKind::for_source(&k) {
                rem_sources[kind.slot_idx()].insert(k);
            }
        }

        #[allow(unused_mut)]
        let mut next_c_rej = self.c_rejected_header_paths.clone();
        #[allow(unused_mut)]
        let mut next_c_rej_known = self.c_rejected_inventory_known;
        #[cfg(feature = "lang-c")]
        {
            let c_idx = PartitionKind::C.slot_idx();
            if let Some(explicit) = next_c_rejected_headers {
                next_c_rej.clear();
                for raw_r in explicit {
                    let r = normalize_ws_rel_path(raw_r);
                    if crate::scanner::is_c_header_path(&r)
                        && !upd_sources[c_idx]
                            .get(&r)
                            .is_some_and(|b| crate::scanner::is_c_source_admitted(&r, b))
                    {
                        next_c_rej.insert(r);
                    }
                }
                next_c_rej_known = true;
            } else {
                for rem_p in &rem_sources[c_idx] {
                    next_c_rej.remove(rem_p);
                }
                for (upd_p, bytes) in &upd_sources[c_idx] {
                    if crate::scanner::is_c_source_admitted(upd_p, bytes) {
                        next_c_rej.remove(upd_p);
                    } else if crate::scanner::is_c_header_path(upd_p) {
                        next_c_rej.insert(upd_p.clone());
                    }
                }
            }
        }
        #[cfg(not(feature = "lang-c"))]
        let _ = next_c_rejected_headers;

        #[allow(unused_mut)]
        let mut next_cpp_rej = self.cpp_rejected_header_paths.clone();
        #[allow(unused_mut)]
        let mut next_cpp_rej_known = self.cpp_rejected_inventory_known;
        #[cfg(feature = "lang-cpp")]
        {
            let cpp_idx = PartitionKind::Cpp.slot_idx();
            if let Some(explicit) = next_cpp_rejected_headers {
                next_cpp_rej.clear();
                for raw_r in explicit {
                    let r = normalize_ws_rel_path(raw_r);
                    if crate::scanner::is_cpp_header_path(&r)
                        && !upd_sources[cpp_idx]
                            .get(&r)
                            .is_some_and(|b| crate::scanner::is_cpp_source_admitted(&r, b))
                    {
                        next_cpp_rej.insert(r);
                    }
                }
                next_cpp_rej_known = true;
            } else {
                for rem_p in &rem_sources[cpp_idx] {
                    next_cpp_rej.remove(rem_p);
                }
                for (upd_p, bytes) in &upd_sources[cpp_idx] {
                    if crate::scanner::is_cpp_source_admitted(upd_p, bytes) {
                        next_cpp_rej.remove(upd_p);
                    } else if crate::scanner::is_cpp_header_path(upd_p) {
                        next_cpp_rej.insert(upd_p.clone());
                    }
                }
            }
        }
        #[cfg(not(feature = "lang-cpp"))]
        let _ = next_cpp_rejected_headers;

        #[allow(unused_mut)]
        let mut next_kt_inv = self.kotlin_inventory.clone();
        #[allow(unused_mut)]
        let mut next_kt_inv_known = self.kotlin_inventory_known;
        #[cfg(feature = "lang-kotlin")]
        {
            let kt_idx = PartitionKind::Kotlin.slot_idx();
            let java_idx = PartitionKind::Java.slot_idx();
            if let Some(explicit) = next_kotlin_inventory {
                next_kt_inv.rejected_kt_paths.clear();
                for raw_r in &explicit.rejected_kt_paths {
                    let r = normalize_ws_rel_path(raw_r);
                    if crate::scanner::is_kotlin_candidate_path(&r)
                        && !upd_sources[kt_idx]
                            .get(&r)
                            .is_some_and(|b| crate::scanner::is_kotlin_source_admitted(&r, b))
                    {
                        next_kt_inv.rejected_kt_paths.insert(r);
                    }
                }
                next_kt_inv.colocated_java_paths.clear();
                for raw_j in &explicit.colocated_java_paths {
                    let j = normalize_ws_rel_path(raw_j);
                    if j.ends_with(".java") {
                        next_kt_inv.colocated_java_paths.insert(j);
                    }
                }
                next_kt_inv_known = true;
            } else {
                for rem_p in &rem_sources[kt_idx] {
                    next_kt_inv.rejected_kt_paths.remove(rem_p);
                }
                for (upd_p, bytes) in &upd_sources[kt_idx] {
                    if crate::scanner::is_kotlin_source_admitted(upd_p, bytes) {
                        next_kt_inv.rejected_kt_paths.remove(upd_p);
                    } else if crate::scanner::is_kotlin_candidate_path(upd_p) {
                        next_kt_inv.rejected_kt_paths.insert(upd_p.clone());
                    }
                }
                for rem_j in &rem_sources[java_idx] {
                    next_kt_inv.colocated_java_paths.remove(rem_j);
                }
                for upd_j in upd_sources[java_idx].keys() {
                    if upd_j.ends_with(".java") {
                        next_kt_inv.colocated_java_paths.insert(upd_j.clone());
                    }
                }
            }
        }
        #[cfg(not(feature = "lang-kotlin"))]
        let _ = next_kotlin_inventory;

        #[allow(unused_mut)]
        let mut next_swift_inv = self.swift_inventory.clone();
        #[allow(unused_mut)]
        let mut next_swift_inv_known = self.swift_inventory_known;
        #[cfg(feature = "lang-swift")]
        {
            let sw_idx = PartitionKind::Swift.slot_idx();
            if let Some(explicit) = next_swift_inventory {
                next_swift_inv.rejected_swift_paths.clear();
                for raw_r in &explicit.rejected_swift_paths {
                    let r = normalize_ws_rel_path(raw_r);
                    if crate::scanner::is_swift_candidate_path(&r)
                        && !upd_sources[sw_idx]
                            .get(&r)
                            .is_some_and(|b| crate::scanner::is_swift_source_admitted(&r, b))
                    {
                        next_swift_inv.rejected_swift_paths.insert(r);
                    }
                }
                next_swift_inv_known = true;
            } else {
                for rem_p in &rem_sources[sw_idx] {
                    next_swift_inv.rejected_swift_paths.remove(rem_p);
                }
                for (upd_p, bytes) in &upd_sources[sw_idx] {
                    if crate::scanner::is_swift_source_admitted(upd_p, bytes) {
                        next_swift_inv.rejected_swift_paths.remove(upd_p);
                    } else if crate::scanner::is_swift_candidate_path(upd_p) {
                        next_swift_inv.rejected_swift_paths.insert(upd_p.clone());
                    }
                }
            }
        }
        #[cfg(not(feature = "lang-swift"))]
        let _ = next_swift_inventory;

        let mut changed = [false; PARTITION_SLOTS];
        for kind in PartitionKind::ALL {
            let idx = kind.slot_idx();
            changed[idx] = kind.is_compiled()
                && (has_enabled_upd[idx]
                    || (!rem_sources[idx].is_empty() && self.slots[idx].is_some())
                    || manifest_changed[idx]);
        }
        #[cfg(feature = "lang-c")]
        {
            let c_idx = PartitionKind::C.slot_idx();
            if !next_c_rej_known
                && self.slots[c_idx].is_none()
                && upd_sources[c_idx]
                    .iter()
                    .any(|(r, b)| crate::scanner::is_c_source_admitted(r, b))
            {
                return Err(IrInvariantError::DanglingEdgeSource {
                    src: "cannot create C partition via delta-only apply_changes on hydrated workspace with unknown C rejected-header inventory".to_string(),
                });
            }
            if let Some(PartitionInstance::C(ref c_builder)) = self.slots[c_idx] {
                if c_builder.known_rejected_headers() != &next_c_rej {
                    changed[c_idx] = true;
                }
            }
        }
        #[cfg(feature = "lang-cpp")]
        {
            let cpp_idx = PartitionKind::Cpp.slot_idx();
            if !next_cpp_rej_known
                && self.slots[cpp_idx].is_none()
                && upd_sources[cpp_idx]
                    .iter()
                    .any(|(r, b)| crate::scanner::is_cpp_source_admitted(r, b))
            {
                return Err(IrInvariantError::DanglingEdgeSource {
                    src: "cannot create C++ partition via delta-only apply_changes on hydrated workspace with unknown C++ rejected-header inventory".to_string(),
                });
            }
            if let Some(PartitionInstance::Cpp(ref cpp_builder)) = self.slots[cpp_idx] {
                if cpp_builder.known_rejected_headers() != &next_cpp_rej {
                    changed[cpp_idx] = true;
                }
            }
        }
        #[cfg(feature = "lang-kotlin")]
        {
            let kt_idx = PartitionKind::Kotlin.slot_idx();
            if !next_kt_inv_known
                && self.slots[kt_idx].is_none()
                && upd_sources[kt_idx]
                    .iter()
                    .any(|(r, b)| crate::scanner::is_kotlin_source_admitted(r, b))
            {
                return Err(IrInvariantError::DanglingEdgeSource {
                    src: "cannot create Kotlin partition via delta-only apply_changes on hydrated workspace with unknown Kotlin inventory".to_string(),
                });
            }
            if let Some(PartitionInstance::Kotlin(ref kt_builder)) = self.slots[kt_idx] {
                if kt_builder.known_kotlin_inventory() != &next_kt_inv {
                    changed[kt_idx] = true;
                }
            }
        }
        #[cfg(feature = "lang-swift")]
        {
            let sw_idx = PartitionKind::Swift.slot_idx();
            if !next_swift_inv_known
                && self.slots[sw_idx].is_none()
                && upd_sources[sw_idx]
                    .iter()
                    .any(|(r, b)| crate::scanner::is_swift_source_admitted(r, b))
            {
                return Err(IrInvariantError::DanglingEdgeSource {
                    src: "cannot create Swift partition via delta-only apply_changes on hydrated workspace with unknown Swift inventory".to_string(),
                });
            }
            if let Some(PartitionInstance::Swift(ref sw_builder)) = self.slots[sw_idx] {
                if sw_builder.known_swift_inventory() != &next_swift_inv {
                    changed[sw_idx] = true;
                }
            }
        }

        let mutated_indices: Vec<usize> = (0..PARTITION_SLOTS).filter(|&i| changed[i]).collect();
        let any_manifest_changed = manifest_changed.iter().any(|&c| c);

        if mutated_indices.len() == 1 && !any_manifest_changed {
            let target_idx = mutated_indices[0];
            if self.slots[target_idx].is_some() {
                for k in upd_sources[target_idx].keys() {
                    for (other_idx, slot) in self.slots.iter().enumerate() {
                        if other_idx != target_idx
                            && slot
                                .as_ref()
                                .is_some_and(|b| b.graph().files.contains_key(k))
                        {
                            return Err(IrInvariantError::DanglingEdgeSource {
                                src: format!("duplicate file in workspace merge: {k}"),
                            });
                        }
                    }
                }

                let target_kind = PartitionKind::ALL[target_idx];
                let ws_graph = &mut self.graph;
                let outcome_slot = &mut self.last_apply_fast_delta_outcome;
                let full_merge_slot = &mut self.last_apply_full_merge_outcome;
                let (left, mid_and_right) = self.slots.split_at_mut(target_idx);
                let (target_slot, right) = mid_and_right.split_at_mut(1);

                let mut other_parts: Vec<(&str, &GraphIr)> = Vec::new();
                for (i, slot) in left.iter().enumerate() {
                    if let Some(ref b) = slot {
                        let g = b.graph();
                        let n = g.files.len() as u64;
                        combined.parse_reused_file_count += n;
                        combined.fully_reused_file_count += n;
                        combined.unchanged_reused_files.extend(g.files.keys().cloned());
                        other_parts.push((PartitionKind::ALL[i].waiter_ns(), g));
                    }
                }
                for (offset, slot) in right.iter().enumerate() {
                    if let Some(ref b) = slot {
                        let i = target_idx + 1 + offset;
                        let g = b.graph();
                        let n = g.files.len() as u64;
                        combined.parse_reused_file_count += n;
                        combined.fully_reused_file_count += n;
                        combined.unchanged_reused_files.extend(g.files.keys().cloned());
                        other_parts.push((PartitionKind::ALL[i].waiter_ns(), g));
                    }
                }

                let mut target_empty = false;
                let mut single_report = IncrementalUpdateReport::default();
                if let Some(ref mut b) = target_slot[0] {
                    let r = match (target_kind, b) {
                        #[cfg(feature = "lang-c")]
                        (PartitionKind::C, PartitionInstance::C(ref mut cb)) => {
                            cb.apply_changes_with_rejected_headers(
                                &upd_sources[target_idx],
                                &rem_sources[target_idx],
                                Some(&next_c_rej),
                                |g, rep| {
                                    stage_and_verify_single_partition_delta(
                                        ws_graph,
                                        target_kind.waiter_ns(),
                                        g,
                                        rep,
                                        &other_parts,
                                        post_merge_check,
                                        outcome_slot,
                                        full_merge_slot,
                                    )
                                },
                            )?
                        }
                        #[cfg(feature = "lang-cpp")]
                        (PartitionKind::Cpp, PartitionInstance::Cpp(ref mut cppb)) => {
                            cppb.apply_changes_with_rejected_headers(
                                &upd_sources[target_idx],
                                &rem_sources[target_idx],
                                Some(&next_cpp_rej),
                                |g, rep| {
                                    stage_and_verify_single_partition_delta(
                                        ws_graph,
                                        target_kind.waiter_ns(),
                                        g,
                                        rep,
                                        &other_parts,
                                        post_merge_check,
                                        outcome_slot,
                                        full_merge_slot,
                                    )
                                },
                            )?
                        }
                        #[cfg(feature = "lang-kotlin")]
                        (PartitionKind::Kotlin, PartitionInstance::Kotlin(ref mut ktb)) => {
                            ktb.apply_changes_with_inventory(
                                &upd_sources[target_idx],
                                &rem_sources[target_idx],
                                Some(&next_kt_inv),
                                |g, rep| {
                                    stage_and_verify_single_partition_delta(
                                        ws_graph,
                                        target_kind.waiter_ns(),
                                        g,
                                        rep,
                                        &other_parts,
                                        post_merge_check,
                                        outcome_slot,
                                        full_merge_slot,
                                    )
                                },
                            )?
                        }
                        #[cfg(feature = "lang-swift")]
                        (PartitionKind::Swift, PartitionInstance::Swift(ref mut swb)) => {
                            swb.apply_changes_with_inventory(
                                &upd_sources[target_idx],
                                &rem_sources[target_idx],
                                Some(&next_swift_inv),
                                |g, rep| {
                                    stage_and_verify_single_partition_delta(
                                        ws_graph,
                                        target_kind.waiter_ns(),
                                        g,
                                        rep,
                                        &other_parts,
                                        post_merge_check,
                                        outcome_slot,
                                        full_merge_slot,
                                    )
                                },
                            )?
                        }
                        (_, other_b) => other_b.apply_changes_with_staged_check(
                            &upd_sources[target_idx],
                            &rem_sources[target_idx],
                            &upd_manifests[target_idx],
                            &rem_manifests[target_idx],
                            |g, rep| {
                                stage_and_verify_single_partition_delta(
                                    ws_graph,
                                    target_kind.waiter_ns(),
                                    g,
                                    rep,
                                    &other_parts,
                                    post_merge_check,
                                    outcome_slot,
                                    full_merge_slot,
                                )
                            },
                        )?,
                    };
                    target_empty = target_slot[0]
                        .as_ref()
                        .is_some_and(|inst| inst.graph().files.is_empty());
                    single_report = r;
                }

                let _ = outcome_slot;
                let _ = full_merge_slot;
                combined.merge_from(single_report);
                if target_empty {
                    self.slots[target_idx] = None;
                }
                if let Some(nm) = next_manifests.take() {
                    self.manifests = nm;
                }
                self.c_rejected_header_paths = next_c_rej;
                self.c_rejected_inventory_known = next_c_rej_known;
                self.cpp_rejected_header_paths = next_cpp_rej;
                self.cpp_rejected_inventory_known = next_cpp_rej_known;
                self.kotlin_inventory = next_kt_inv;
                self.kotlin_inventory_known = next_kt_inv_known;
                self.swift_inventory = next_swift_inv;
                self.swift_inventory_known = next_swift_inv_known;
                return Ok(combined);
            }
        }

        let next_manifests_ref = next_manifests.as_ref().unwrap_or(&self.manifests);
        let mut next_slots: [Option<PartitionInstance>; PARTITION_SLOTS] = Default::default();

        for kind in PartitionKind::ALL {
            let idx = kind.slot_idx();
            if changed[idx] {
                if let Some(mut b) = self.slots[idx].clone() {
                    let r = match (kind, &mut b) {
                        #[cfg(feature = "lang-c")]
                        (PartitionKind::C, PartitionInstance::C(ref mut cb)) => {
                            cb.apply_changes_with_rejected_headers(
                                &upd_sources[idx],
                                &rem_sources[idx],
                                Some(&next_c_rej),
                                |_, _| Ok(()),
                            )?
                        }
                        #[cfg(feature = "lang-cpp")]
                        (PartitionKind::Cpp, PartitionInstance::Cpp(ref mut cppb)) => {
                            cppb.apply_changes_with_rejected_headers(
                                &upd_sources[idx],
                                &rem_sources[idx],
                                Some(&next_cpp_rej),
                                |_, _| Ok(()),
                            )?
                        }
                        #[cfg(feature = "lang-kotlin")]
                        (PartitionKind::Kotlin, PartitionInstance::Kotlin(ref mut ktb)) => {
                            ktb.apply_changes_with_inventory(
                                &upd_sources[idx],
                                &rem_sources[idx],
                                Some(&next_kt_inv),
                                |_, _| Ok(()),
                            )?
                        }
                        #[cfg(feature = "lang-swift")]
                        (PartitionKind::Swift, PartitionInstance::Swift(ref mut swb)) => {
                            swb.apply_changes_with_inventory(
                                &upd_sources[idx],
                                &rem_sources[idx],
                                Some(&next_swift_inv),
                                |_, _| Ok(()),
                            )?
                        }
                        (_, other_b) => other_b.apply_changes_partition(
                            &upd_sources[idx],
                            &rem_sources[idx],
                            &upd_manifests[idx],
                            &rem_manifests[idx],
                        )?,
                    };
                    combined.merge_from(r);
                    if !b.graph().files.is_empty() {
                        next_slots[idx] = Some(b);
                    }
                } else if has_enabled_upd[idx] {
                    if let Some(b) = build_partition_from_sources_with_inventories(
                        kind,
                        &upd_sources[idx],
                        next_manifests_ref,
                        &next_c_rej,
                        &next_cpp_rej,
                        &next_kt_inv,
                        &next_swift_inv,
                        false,
                    ).map_err(|error| match error {
                        DirtyWorkspaceError::Invariant(error) => error,
                        DirtyWorkspaceError::Resource(_) => unreachable!("incremental workspace has no overlay admission"),
                    })? {
                        let n = b.graph().files.len() as u64;
                        combined.parsed_file_count += n;
                        combined.resolved_file_count += n;
                        combined.parse_call_count += n;
                        if n > 0 {
                            combined.parser_init_count += 1;
                        }
                        if kind.sets_conservative_fallback_on_initial_create() {
                            combined.conservative_fallback_triggered = true;
                        }
                        for f in b.graph().files.keys() {
                            combined.reparsed_files.insert(f.clone());
                            combined.reresolved_files.insert(f.clone());
                            combined.invalidations.push(FileInvalidationRecord {
                                file: f.clone(),
                                reasons: [InvalidationReason::FileAdded].into_iter().collect(),
                            });
                        }
                        next_slots[idx] = Some(b);
                    }
                }
            } else if let Some(ref b) = self.slots[idx] {
                let n = b.graph().files.len() as u64;
                combined.parse_reused_file_count += n;
                combined.fully_reused_file_count += n;
                combined
                    .unchanged_reused_files
                    .extend(b.graph().files.keys().cloned());
            }
        }

        let mut parts: Vec<(&str, &GraphIr)> = Vec::new();
        for kind in PartitionKind::ALL {
            let idx = kind.slot_idx();
            let b_ref = if changed[idx] {
                next_slots[idx].as_ref()
            } else {
                self.slots[idx].as_ref()
            };
            if let Some(b) = b_ref {
                parts.push((kind.waiter_ns(), b.graph()));
            }
        }

        let merged = merge_graph_irs(&parts)?;
        if let Err(err) = post_merge_check(&merged) {
            self.last_apply_full_merge_outcome = FullMergeOutcome::PostCheckRollback;
            return Err(err);
        }

        // Commit transactionally ONLY after merge + validate_invariants() + post_merge_check succeed
        self.graph = merged;
        self.last_apply_full_merge_outcome = FullMergeOutcome::Committed;
        if let Some(nm) = next_manifests {
            self.manifests = nm;
        }
        self.c_rejected_header_paths = next_c_rej;
        self.c_rejected_inventory_known = next_c_rej_known;
        self.cpp_rejected_header_paths = next_cpp_rej;
        self.cpp_rejected_inventory_known = next_cpp_rej_known;
        self.kotlin_inventory = next_kt_inv;
        self.kotlin_inventory_known = next_kt_inv_known;
        self.swift_inventory = next_swift_inv;
        self.swift_inventory_known = next_swift_inv_known;
        for (idx, next) in next_slots.into_iter().enumerate() {
            if changed[idx] {
                self.slots[idx] = next;
            }
        }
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
        for kind in PartitionKind::ALL {
            if let Some(ref b) = self.slots[kind.slot_idx()] {
                out.extend(b.export_cache_entries()?);
            }
        }
        Ok(out)
    }

    pub(crate) fn from_hydrated_snapshot(
        files: &[crate::ir_cache::HydratedPartitionFile],
        manifests: &BTreeMap<String, Vec<u8>>,
        max_blob_bytes: usize,
        max_total_bytes: usize,
    ) -> Result<Self, crate::ir_cache::IrCacheError> {
        let mut grouped: [Vec<&crate::ir_cache::HydratedPartitionFile>; PARTITION_SLOTS] =
            Default::default();

        for f in files {
            let Some(kind) = PartitionKind::from_cache_name(&f.partition) else {
                return Err(crate::ir_cache::IrCacheError::Integrity(format!(
                    "unknown cached partition '{}'",
                    f.partition
                )));
            };
            grouped[kind.slot_idx()].push(f);
        }

        let mut decoded_acc = 0usize;
        let mut slots: [Option<PartitionInstance>; PARTITION_SLOTS] = Default::default();
        for kind in PartitionKind::ALL {
            let idx = kind.slot_idx();
            slots[idx] = hydrate_partition_from_entries(
                kind,
                &grouped[idx],
                manifests,
                max_blob_bytes,
                max_total_bytes,
                &mut decoded_acc,
            )?;
        }

        let mut parts: Vec<(&str, &GraphIr)> = Vec::new();
        for kind in PartitionKind::ALL {
            if let Some(ref b) = slots[kind.slot_idx()] {
                parts.push((kind.waiter_ns(), b.graph()));
            }
        }

        let graph = merge_graph_irs(&parts)?;
        let mut norm_manifests = BTreeMap::new();
        for (rel, bytes) in manifests {
            norm_manifests.insert(normalize_ws_rel_path(rel), bytes.clone());
        }
        let (c_rejected_header_paths, c_rejected_inventory_known) = {
            #[cfg(feature = "lang-c")]
            {
                if let Some(PartitionInstance::C(ref cb)) = slots[PartitionKind::C.slot_idx()] {
                    (cb.known_rejected_headers().clone(), true)
                } else {
                    (BTreeSet::new(), false)
                }
            }
            #[cfg(not(feature = "lang-c"))]
            {
                (BTreeSet::new(), true)
            }
        };

        let (cpp_rejected_header_paths, cpp_rejected_inventory_known) = {
            #[cfg(feature = "lang-cpp")]
            {
                if let Some(PartitionInstance::Cpp(ref cppb)) = slots[PartitionKind::Cpp.slot_idx()]
                {
                    (cppb.known_rejected_headers().clone(), true)
                } else {
                    (BTreeSet::new(), false)
                }
            }
            #[cfg(not(feature = "lang-cpp"))]
            {
                (BTreeSet::new(), true)
            }
        };

        let (kotlin_inventory, kotlin_inventory_known) = {
            #[cfg(feature = "lang-kotlin")]
            {
                if let Some(PartitionInstance::Kotlin(ref ktb)) =
                    slots[PartitionKind::Kotlin.slot_idx()]
                {
                    (ktb.known_kotlin_inventory().clone(), true)
                } else {
                    (KotlinPhysicalInventory::default(), false)
                }
            }
            #[cfg(not(feature = "lang-kotlin"))]
            {
                (KotlinPhysicalInventory::default(), true)
            }
        };
        let (swift_inventory, swift_inventory_known) = {
            #[cfg(feature = "lang-swift")]
            {
                if let Some(PartitionInstance::Swift(ref swb)) =
                    slots[PartitionKind::Swift.slot_idx()]
                {
                    (swb.known_swift_inventory().clone(), true)
                } else {
                    (SwiftPhysicalInventory::default(), false)
                }
            }
            #[cfg(not(feature = "lang-swift"))]
            {
                (SwiftPhysicalInventory::default(), true)
            }
        };
        Ok(Self {
            graph,
            manifests: norm_manifests,
            slots,
            c_rejected_header_paths,
            c_rejected_inventory_known,
            cpp_rejected_header_paths,
            cpp_rejected_inventory_known,
            kotlin_inventory,
            kotlin_inventory_known,
            swift_inventory,
            swift_inventory_known,
            last_apply_fast_delta_outcome: FastDeltaOutcome::NotAttempted,
            last_apply_full_merge_outcome: FullMergeOutcome::NotExecuted,
        })
    }

    #[cfg(all(
        test,
        feature = "lang-python",
        feature = "lang-typescript",
        feature = "lang-rust"
    ))]
    fn partition_graph(&self, kind: PartitionKind) -> Option<&GraphIr> {
        self.slots[kind.slot_idx()].as_ref().map(LanguagePartition::graph)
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
                None,
                None,
                None,
                None,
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
        assert!(ws.partition_graph(PartitionKind::TsJs).is_none());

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
        let py_part = ws.partition_graph(PartitionKind::Python).unwrap().clone();
        let rs_part = ws.partition_graph(PartitionKind::Rust).unwrap().clone();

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
            }.into(),
        );
        bad_next.edges.insert(IrEdge::new(
            "py/a.py::p#function",
            "py/a.py::extra_fn#function",
            crate::RelationKind::Calls,
            crate::ir::EdgeProvenanceKind::LexicalDirectCall,
            "py/a.py",
            5,
            vec!["extra_fn()".to_string()],
        ).into());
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
            }.into());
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
        ).into());
        let mut rep = IncrementalUpdateReport::default();
        rep.reparsed_files.insert("py/a.py".to_string());
        rep.reresolved_files.insert("py/a.py".to_string());
        rep.unchanged_reused_files.insert("py/b.py".to_string());

        // 1. Reject the fallback post-check so `*ws_graph = merged` does NOT run;
        //    this directly verifies `undo.rollback(ws_graph)` restored exact original state.
        let mut outcome = FastDeltaOutcome::NotAttempted;
        let mut full_outcome = FullMergeOutcome::NotExecuted;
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
            &mut full_outcome,
        )
        .unwrap_err();
        assert!(matches!(err, IrInvariantError::DanglingEdgeSource { .. }));
        assert_eq!(outcome, FastDeltaOutcome::ValidationRollbackFallback);
        assert_eq!(full_outcome, FullMergeOutcome::PostCheckRollback);
        assert_eq!(ws_graph, orig_ws_graph);

        // 2. Subsequent valid fallback commits `merged` cleanly.
        let mut outcome2 = FastDeltaOutcome::NotAttempted;
        let mut full_outcome2 = FullMergeOutcome::NotExecuted;
        stage_and_verify_single_partition_delta(
            &mut ws_graph,
            "py",
            &bad_next,
            &rep,
            &[("rs", &rs_part)],
            |_| Ok(()),
            &mut outcome2,
            &mut full_outcome2,
        )
        .expect("validated fallback succeeds");
        assert_eq!(outcome2, FastDeltaOutcome::ValidationRollbackFallback);
        assert_eq!(full_outcome2, FullMergeOutcome::Committed);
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
        let rs_part_with_b = ws.partition_graph(PartitionKind::Rust).unwrap().clone();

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
        let mut full_out_iso = FullMergeOutcome::NotExecuted;
        stage_and_verify_single_partition_delta(
            &mut ws_iso,
            "rs",
            &next_old_only,
            &rep_iso,
            &[],
            |_| Ok(()),
            &mut out_iso,
            &mut full_out_iso,
        )
        .expect("old-only fallback succeeds");
        assert_eq!(out_iso, FastDeltaOutcome::NotAttempted);
        assert_eq!(full_out_iso, FullMergeOutcome::Committed);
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
            }.into(),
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
        ).into());
        let mut ws_swap = ws_with_b_graph.clone();
        let mut out_swap = FastDeltaOutcome::Committed;
        let mut full_out_swap = FullMergeOutcome::NotExecuted;
        stage_and_verify_single_partition_delta(
            &mut ws_swap,
            "rs",
            &next_swap,
            &rep_iso,
            &[],
            |_| Ok(()),
            &mut out_swap,
            &mut full_out_swap,
        )
        .expect("same-cardinality trait swap fallback succeeds");
        assert_eq!(out_swap, FastDeltaOutcome::NotAttempted);
        assert_eq!(full_out_swap, FullMergeOutcome::Committed);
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
        let mut full_out_rem_err = FullMergeOutcome::NotExecuted;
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
            &mut full_out_rem_err,
        )
        .unwrap_err();
        assert!(matches!(err_rem, IrInvariantError::DanglingEdgeSource { .. }));
        assert_eq!(out_rem_err, FastDeltaOutcome::NotAttempted);
        assert_eq!(full_out_rem_err, FullMergeOutcome::PostCheckRollback);
        assert_eq!(ws_rem_err, ws_with_b_graph);

        let mut ws_rem_ok = ws_with_b_graph;
        let mut out_rem_ok = FastDeltaOutcome::Committed;
        let mut full_out_rem_ok = FullMergeOutcome::NotExecuted;
        stage_and_verify_single_partition_delta(
            &mut ws_rem_ok,
            "rs",
            &next_removed,
            &rep_rem_iso,
            &[],
            |_| Ok(()),
            &mut out_rem_ok,
            &mut full_out_rem_ok,
        )
        .expect("removal fallback succeeds");
        assert_eq!(out_rem_ok, FastDeltaOutcome::NotAttempted);
        assert_eq!(full_out_rem_ok, FullMergeOutcome::Committed);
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
        let mut full_outcome = FullMergeOutcome::Committed;
        stage_and_verify_single_partition_delta(
            &mut delta_ws,
            "py",
            &py_g,
            &rep,
            &[("tsjs", &ts_g)],
            |_| Ok(()),
            &mut outcome,
            &mut full_outcome,
        )
        .unwrap();
        assert_eq!(outcome, FastDeltaOutcome::Committed);
        assert_eq!(full_outcome, FullMergeOutcome::NotExecuted);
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

impl WorkspaceGraphBuilder {
    /// Full publication path for the bounded drivers. The retained workspace
    /// builder continues to support V2 cache hydration and dirty transactions.
    pub(crate) fn build_compact_for_publish(
        worktree_root: &Path,
        inventory: &crate::scanner::WorktreeInventory,
        enabled_langs_mask: u32,
        governor: &mut crate::resource::ResourceGovernor,
    ) -> Result<crate::compact_ir::CompactGraphStore, crate::publish::PublishError> {
        use crate::compact_ir::{CompactGraphSink, CompactValidationError};
        use crate::partition_driver::{
            compact_error, sample_boundary, DependencySink, LanguagePartitionDriver,
            LegacyPartitionDrainAdapter, SourceBatches,
        };
        use crate::resource::{allocate_admitted_vec, CapacityClass, ResourceBudgetError};

        let mut exact = governor.for_dirty_overlay();
        let governor = &mut exact;
        let batches = SourceBatches::open(worktree_root, inventory, enabled_langs_mask)?;
        let mut sink = CompactGraphSink::new(governor).map_err(compact_error)?;
        let mut deps = DependencySink::new(governor)?;
        let mut legacy = LegacyPartitionDrainAdapter::new(governor)?;

        #[cfg(feature = "lang-swift")]
        let mut swift_driver = crate::swift_ir::SwiftPartitionDriver::default();
        #[cfg(feature = "lang-swift")]
        let mut swift: Option<&mut dyn LanguagePartitionDriver> = Some(&mut swift_driver);
        #[cfg(not(feature = "lang-swift"))]
        let mut swift: Option<&mut dyn LanguagePartitionDriver> = None;
        #[cfg(feature = "lang-java")]
        let mut java_driver = crate::java_ir::JavaPartitionDriver::default();
        #[cfg(feature = "lang-java")]
        let mut java: Option<&mut dyn LanguagePartitionDriver> = Some(&mut java_driver);
        #[cfg(not(feature = "lang-java"))]
        let mut java: Option<&mut dyn LanguagePartitionDriver> = None;
        #[cfg(feature = "lang-kotlin")]
        let mut kotlin_driver = crate::kotlin_ir::KotlinPartitionDriver::default();
        #[cfg(feature = "lang-kotlin")]
        let mut kotlin: Option<&mut dyn LanguagePartitionDriver> = Some(&mut kotlin_driver);
        #[cfg(not(feature = "lang-kotlin"))]
        let mut kotlin: Option<&mut dyn LanguagePartitionDriver> = None;

        #[cfg(feature = "lang-go")]
        let mut go_driver = crate::go_ir::GoPartitionDriver::default();
        #[cfg(feature = "lang-go")]
        let mut go: Option<&mut dyn LanguagePartitionDriver> = Some(&mut go_driver);
        #[cfg(not(feature = "lang-go"))]
        let mut go: Option<&mut dyn LanguagePartitionDriver> = None;

        #[cfg(feature = "lang-bash")]
        let mut bash_driver = crate::bash_ir::BashPartitionDriver::default();
        #[cfg(feature = "lang-bash")]
        let mut bash: Option<&mut dyn LanguagePartitionDriver> = Some(&mut bash_driver);
        #[cfg(not(feature = "lang-bash"))]
        let mut bash: Option<&mut dyn LanguagePartitionDriver> = None;

        #[cfg(feature = "lang-csharp")]
        let mut csharp_driver = crate::csharp_ir::CSharpPartitionDriver::default();
        #[cfg(feature = "lang-csharp")]
        let mut csharp: Option<&mut dyn LanguagePartitionDriver> = Some(&mut csharp_driver);
        #[cfg(not(feature = "lang-csharp"))]
        let mut csharp: Option<&mut dyn LanguagePartitionDriver> = None;

        #[cfg(feature = "lang-c")]
        let mut c_driver = crate::c_ir::CPartitionDriver::default();
        #[cfg(feature = "lang-c")]
        let mut c: Option<&mut dyn LanguagePartitionDriver> = Some(&mut c_driver);
        #[cfg(not(feature = "lang-c"))]
        let mut c: Option<&mut dyn LanguagePartitionDriver> = None;

        #[cfg(feature = "lang-cpp")]
        let mut cpp_driver = crate::cpp_ir::CppPartitionDriver::default();
        #[cfg(feature = "lang-cpp")]
        let mut cpp: Option<&mut dyn LanguagePartitionDriver> = Some(&mut cpp_driver);
        #[cfg(not(feature = "lang-cpp"))]
        let mut cpp: Option<&mut dyn LanguagePartitionDriver> = None;

        for driver in [&mut swift, &mut java, &mut kotlin, &mut go, &mut bash, &mut csharp, &mut c, &mut cpp].into_iter().flatten() {
            driver.extract_partition(&batches, &mut sink, governor)?;
        }
        let mut manifests = BTreeMap::new();
        let mut manifest_reservations = Vec::new();
        for entry in &inventory.manifest_entries {
            let batch = batches.read_batch(entry, governor)?;
            let admission = governor.try_admit_guard(
                CapacityClass::TransientWorking, "compact-builder", "legacy-manifests", entry.size_bytes,
            )?;
            let mut bytes = allocate_admitted_vec(
                batch.bytes().len(), "compact-builder", "legacy-manifests",
            )?;
            bytes.extend_from_slice(batch.bytes());
            manifests.insert(entry.rel_path.clone(), bytes);
            manifest_reservations.push(admission);
        }
        for kind in PartitionKind::ALL {
            if !kind.is_compiled()
                || matches!(kind, PartitionKind::Java | PartitionKind::Kotlin | PartitionKind::Swift | PartitionKind::Go | PartitionKind::Bash | PartitionKind::CSharp | PartitionKind::C | PartitionKind::Cpp)
                || batches.entries(kind).next().is_none()
            {
                continue;
            }

            sample_boundary(governor, "before-legacy-partition")?;
            let mut sources = BTreeMap::new();
            let mut reservations = Vec::new();
            for entry in batches.entries(kind) {
                let batch = batches.read_batch(entry, governor)?;
                let estimate = entry.size_bytes.checked_mul(12).and_then(|n| n.checked_add(4096))
                    .ok_or(ResourceBudgetError::CapacityArithmeticOverflow {
                        phase: "compact-builder", resource: "legacy-partition",
                    })?;
                let admission = governor.try_admit_guard(
                    CapacityClass::TransientWorking, "compact-builder", "legacy-partition", estimate,
                )?;
                let mut bytes = allocate_admitted_vec(
                    batch.bytes().len(), "compact-builder", "legacy-partition-source",
                )?;
                bytes.extend_from_slice(batch.bytes());
                sources.insert(entry.rel_path.clone(), bytes);
                reservations.push(admission);
            }
            let partition = build_partition_from_sources_with_inventories(
                kind, &sources, &manifests, &inventory.c_rejected_header_paths,
                &inventory.cpp_rejected_header_paths, &inventory.kotlin_inventory,
                &inventory.swift_inventory, false,
            ).map_err(|error| match error {
                DirtyWorkspaceError::Invariant(error) => crate::publish::PublishError::IrInvariant(error),
                DirtyWorkspaceError::Resource(error) => crate::publish::PublishError::ResourceBudget(error),
            })?;
            if let Some(partition) = partition {
                legacy.drain(kind, partition.graph(), &mut sink, governor)?;
            }
            drop(sources);
            drop(reservations);
            sample_boundary(governor, "after-legacy-partition")?;
        }
        drop(manifests);
        drop(manifest_reservations);

        sink.finalize_nodes(governor).map_err(compact_error)?;
        legacy.finalize(&sink, &mut deps)?;
        for driver in [swift, java, kotlin, go, bash, csharp, c, cpp].into_iter().flatten() {
            driver.resolve_partition(&batches, &mut sink, &mut deps, governor)?;
        }
        let store = deps.finish(sink)?;
        store.validate_invariants_direct(governor).map_err(|error| match error {
            CompactValidationError::Legacy(error) => crate::publish::PublishError::IrInvariant(error),
            CompactValidationError::Resource(error) => crate::publish::PublishError::ResourceBudget(error),
            CompactValidationError::InvalidReference =>
                compact_error(crate::compact_ir::CompactIrError::InvalidReference),
        })?;
        sample_boundary(governor, "after-compact-build")?;
        Ok(store)
    }
}

#[cfg(all(test, feature = "compact-test-support", feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift"))]
mod s3a_compact_builder_tests {
    use super::*;
    use crate::resource::{ResourceBudgetConfig, ResourceGovernor};
    use crate::scanner::{
        scan_workspace_inventory_with_options, scan_workspace_worktree_with_options, ScanHooks, ScanOptions,
    };

    #[cfg(any(feature = "lang-go", feature = "lang-python"))]
    #[test]
    fn s3a_rust_working_set_denial_cleans_up_all_three_drivers() {
        use crate::publish::PublishError;
        use crate::resource::{with_test_denial, ResourceBudgetError};

        let options = ScanOptions::default();
        for (path, source, resolver) in [
            ("src/main/java/A.java", "class A { int value() { return 1; } int run() { return value(); } }", "java-resolver-collections"),
            ("src/main/kotlin/A.kt", "fun value() = 1\nfun run() = value()\n", "kotlin-resolver-collections"),
            ("A.swift", "func value() -> Int { 1 }\nfunc run() -> Int { value() }\n", "swift-resolver-collections"),
        ] {
            let root = tempfile::tempdir().unwrap();
            let file = root.path().join(path);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, source).unwrap();
            let inventory = scan_workspace_inventory_with_options(root.path(), &ScanHooks::default(), options).unwrap();
            let mut governor = ResourceGovernor::new(ResourceBudgetConfig::default());
            for site in ["parser-collections", resolver, "resolver-output"] {
                let stopped = with_test_denial("compact-builder", site, 0, || {
                    WorkspaceGraphBuilder::build_compact_for_publish(root.path(), &inventory, options.enabled_langs_mask, &mut governor)
                });
                assert!(matches!(stopped, Err(PublishError::ResourceBudget(
                    ResourceBudgetError::ManagedBudgetExceeded { resource, .. })
                ) if resource == site), "{path} should fail at {site}");
                assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
            }
        }
    }

    #[cfg(any(feature = "lang-go", feature = "lang-python"))]
    #[test]
    fn java_wildcard_resolver_admits_expansion_before_emission() {
        use crate::publish::PublishError;
        use crate::resource::{with_test_denial, ResourceBudgetError};

        let root = tempfile::tempdir().unwrap();
        let java = root.path().join("src/main/java");
        std::fs::create_dir_all(java.join("a")).unwrap();
        std::fs::create_dir_all(java.join("fan")).unwrap();
        std::fs::write(java.join("a/Caller.java"), "package a; import fan.*; class Caller {}\n").unwrap();
        for index in 0..64 {
            let name = format!("C{index}");
            std::fs::write(java.join(format!("fan/{name}.java")), format!("package fan; public class {name} {{}}\n")).unwrap();
        }
        let options = ScanOptions::default();
        let inventory = scan_workspace_inventory_with_options(root.path(), &ScanHooks::default(), options).unwrap();
        let mut governor = ResourceGovernor::new(ResourceBudgetConfig::default());
        let blocked = with_test_denial("compact-builder", "java-resolver-collections", 0, || {
            WorkspaceGraphBuilder::build_compact_for_publish(
                root.path(), &inventory, options.enabled_langs_mask, &mut governor,
            )
        });
        assert!(matches!(blocked, Err(PublishError::ResourceBudget(
            ResourceBudgetError::ManagedBudgetExceeded {
                resource: "java-resolver-collections", requested_bytes, ..
            })
        ) if requested_bytes >= 64 * crate::partition_driver::RESOLVER_ROW_WIDTH as u64));
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
        let store = WorkspaceGraphBuilder::build_compact_for_publish(
            root.path(), &inventory, options.enabled_langs_mask, &mut governor,
        ).unwrap();
        let projected = store.to_legacy_graph_ir_for_test().unwrap();
        let caller_edges = projected.edges.iter().filter(|edge| {
            edge.provenance.site_file.ends_with("a/Caller.java")
                && edge.provenance.kind == crate::ir::EdgeProvenanceKind::WildcardImportResolution
        }).count();
        assert_eq!(caller_edges, 64);
        drop(store);
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
    }

    #[test]
    fn direct_builder_preserves_mixed_partition_ir_and_java_group_membership() {
        let root = tempfile::tempdir().unwrap();
        let fixtures = [
            ("java/src/main/java/p/A.java", "package p; public class A { public int value() { return 1; } }"),
            ("java/src/main/java/p/B.java", "package p; public class B extends A { public int call() { return value(); } }"),
            ("kt/src/main/kotlin/p/Base.kt", "package p\nopen class Base { fun value() = 1 }\n"),
            ("kt/src/main/kotlin/p/Child.kt", "package p\nclass Child : Base() { fun call() = value() }\n"),
            ("swift/C.swift", "func sample() -> Int { return 1 }\n"),
            ("py/a.py", "def sample():\n    return 1\n"),
            ("ts/a.ts", "export function a(): number { return 1; }\n"),
            ("js/a.js", "export function a() { return 1; }\n"),
            ("rust/lib.rs", "pub fn sample() -> i32 { 1 }\n"),
            ("go/main.go", "package main\nfunc Sample() int { return 1 }\n"),
            ("cs/A.cs", "public class A { public int Sample() { return 1; } }\n"),
            ("sh/a.sh", "#!/bin/bash\nsample() { return 0; }\n"),
            ("c/a.c", "int sample(void) { return 1; }\n"),
            ("cpp/a.cpp", "int sample() { return 1; }\n"),
        ];
        for (rel_path, text) in fixtures {
            let path = root.path().join(rel_path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let options = ScanOptions::default();
        let legacy_input = scan_workspace_worktree_with_options(root.path(), &ScanHooks::default(), options).unwrap();
        let legacy = WorkspaceGraphBuilder::build_full_from_map_with_manifests_and_all_inventories(
            &legacy_input.sources, &legacy_input.manifests,
            &legacy_input.c_rejected_header_paths, &legacy_input.cpp_rejected_header_paths,
            &legacy_input.kotlin_inventory, &legacy_input.swift_inventory,
        ).unwrap().into_graph();
        let inventory = scan_workspace_inventory_with_options(root.path(), &ScanHooks::default(), options).unwrap();
        let mut governor = ResourceGovernor::new(ResourceBudgetConfig::default());
        let compact = WorkspaceGraphBuilder::build_compact_for_publish(
            root.path(), &inventory, options.enabled_langs_mask, &mut governor,
        ).unwrap();
        assert_eq!(compact.dependencies.java_groups.len(), 1);
        assert_eq!(compact.to_legacy_graph_ir_for_test().unwrap(), legacy);
        drop(compact);
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
    }
}
