use crate::compact_ir::PartitionEdge;
#[cfg(any(test, feature = "compact-test-support"))]
use crate::ir::GraphIr;
use crate::ir::{
    verify_p1_ir_01_postcondition, EdgeProvenanceKind, FileIrSummary,
    IncrementalUpdateReport, IrIdentityStability, IrInvariantError,
    IrResolutionCompleteness, NodeIdentityKind, UnresolvedRefKind, UnresolvedRefReason,
    UnresolvedReference,
};
use crate::ir_cache::{
    ExportedPartitionFile, HydratedPartitionFile, IrCacheError,
};
#[cfg(any(test, feature = "compact-test-support"))]
use crate::ir_cache::decode_rkyv;
use crate::java_lang::{
    extract_java_file_with_parser, new_java_parser, normalize_java_rel_path, JavaArgExpr,
    JavaBodyEvent, JavaCallReceiver, JavaCallableBodyEvents, JavaCallableMeta, JavaFileExtraction,
    JavaHeritageKind, JavaHeritageSpec, JavaImportSpec, JavaJpmsExports, JavaJpmsModuleInfo,
    JavaJpmsRequires, JavaModifiers, JavaParamSpec, JavaParseStatus, JavaSymbol, JavaTypeParamSpec,
    JavaTypeRefSite, JavaTypeSpec, JavaVisibility,
};
use crate::export_index::{FileExportSummaries, SummaryLookup};
use crate::partition_driver::{CompactResolverRows, DependencyKeyRows, DependencyKeySet, ResolvedRow, ResolverOutputAdmission, ResolverRows};
use crate::scanner::JAVA_SEMANTICS_COMPAT_VER;
use crate::{Confidence, FileCapability, RelationKind};
use priornoesis_symbol::{Fingerprint, SymbolKey};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

const JAVA_IR_BLOB_MAGIC: &[u8; 8] = b"JAVAIRV\0";
pub const JAVA_IR_CACHE_FORMAT_VER: u32 = 2;
const JAVA_IR_HEADER_LEN: usize = 12;

const CORE_JAVA_LANG_TYPES: &[&str] = &[
    "Object",
    "String",
    "Class",
    "Throwable",
    "Exception",
    "RuntimeException",
    "Error",
    "Integer",
    "Long",
    "Double",
    "Float",
    "Boolean",
    "Byte",
    "Short",
    "Character",
    "Number",
    "Math",
    "System",
    "Thread",
    "Runnable",
    "AutoCloseable",
    "Comparable",
    "Iterable",
    "Cloneable",
    "CharSequence",
    "Override",
    "Deprecated",
    "SuppressWarnings",
    "FunctionalInterface",
    "IllegalArgumentException",
    "IllegalStateException",
    "NullPointerException",
    "UnsupportedOperationException",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum JavaSourceRootKind {
    Main,
    Test,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JavaRootIdentity {
    pub root_id: String,
    pub module_root: String,
    pub kind: JavaSourceRootKind,
}

fn classify_java_source_root(rel_path: &str) -> JavaRootIdentity {
    let norm = normalize_java_rel_path(rel_path);
    if let Some((prefix, _)) = norm.split_once("/src/main/java/") {
        return JavaRootIdentity {
            root_id: format!("{prefix}/src/main/java"),
            module_root: prefix.to_string(),
            kind: JavaSourceRootKind::Main,
        };
    }
    if let Some((prefix, _)) = norm.split_once("/src/test/java/") {
        return JavaRootIdentity {
            root_id: format!("{prefix}/src/test/java"),
            module_root: prefix.to_string(),
            kind: JavaSourceRootKind::Test,
        };
    }
    if norm.starts_with("src/main/java/") {
        return JavaRootIdentity {
            root_id: "src/main/java".to_string(),
            module_root: String::new(),
            kind: JavaSourceRootKind::Main,
        };
    }
    if norm.starts_with("src/test/java/") {
        return JavaRootIdentity {
            root_id: "src/test/java".to_string(),
            module_root: String::new(),
            kind: JavaSourceRootKind::Test,
        };
    }
    if norm.starts_with("src/") {
        return JavaRootIdentity {
            root_id: "src".to_string(),
            module_root: String::new(),
            kind: JavaSourceRootKind::Main,
        };
    }
    JavaRootIdentity {
        root_id: String::new(),
        module_root: String::new(),
        kind: JavaSourceRootKind::Main,
    }
}

#[derive(Debug, Clone)]
struct JavaParsedFile {
    rel_path: String,
    content_blake3: String,
    ext: JavaFileExtraction,
    root: JavaRootIdentity,
}

#[derive(Debug, Clone)]
struct JavaResolvedFile {
    summary: FileIrSummary,
    nodes: BTreeMap<String, std::sync::Arc<JavaIrNodeDto>>,
    edges: BTreeSet<std::sync::Arc<PartitionEdge>>,
    unresolved: BTreeSet<std::sync::Arc<UnresolvedReference>>,
    forward_file_deps: BTreeSet<String>,
    unresolved_waiters: BTreeSet<String>,
}

struct JavaFileResolution<E, U> {
    summary: FileIrSummary,
    #[cfg_attr(not(any(test, feature = "compact-test-support")), allow(dead_code))]
    nodes: BTreeMap<String, JavaIrNodeDto>,
    edges: E,
    unresolved: U,
    forward_file_deps: DependencyKeySet,
    unresolved_waiters: DependencyKeySet,
}

#[derive(Debug, Clone)]
struct JavaFileCacheEntry {
    parsed: JavaParsedFile,
    resolved: JavaResolvedFile,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct TypeIdentity {
    file_path: String,
    fqn: String,
}

#[derive(Debug, Clone)]
struct TypeEntry {
    file_path: String,
    root: JavaRootIdentity,
    package_name: Option<String>,
    fqn: String,
    node_key: String,
    visibility: JavaVisibility,
    stability: IrIdentityStability,
    has_parse_error: bool,
}

impl TypeEntry {
    fn id(&self) -> TypeIdentity {
        TypeIdentity {
            file_path: self.file_path.clone(),
            fqn: self.fqn.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct CallableEntry {
    file_path: String,
    root: JavaRootIdentity,
    package_name: Option<String>,
    top_level_owner: String,
    owner_fqn: String,
    sym: JavaSymbol,
}

impl CallableEntry {
    fn owner_id(&self) -> TypeIdentity {
        TypeIdentity {
            file_path: self.file_path.clone(),
            fqn: self.owner_fqn.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct FieldEntry {
    file_path: String,
    root: JavaRootIdentity,
    package_name: Option<String>,
    top_level_owner: String,
    owner_fqn: String,
    sym: JavaSymbol,
}

impl FieldEntry {
    fn owner_id(&self) -> TypeIdentity {
        TypeIdentity {
            file_path: self.file_path.clone(),
            fqn: self.owner_fqn.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct JpmsRootInfo {
    module_file: String,
    info: JavaJpmsModuleInfo,
    readable_modules: BTreeSet<String>,
}

#[derive(Debug)]
enum JavaIndexRows<T> {
    Ordinary(Vec<T>),
    Exact(crate::resource::BudgetedVec<T>),
}

impl<T> JavaIndexRows<T> {
    fn new(
        governor: Option<&crate::resource::ResourceGovernor>, resource: &'static str,
    ) -> Result<Self, crate::resource::ResourceBudgetError> {
        match governor {
            Some(owner) => Ok(Self::Exact(owner.budgeted_vec(
                crate::resource::CapacityClass::PersistentGraph, "compact-builder", resource,
            )?)),
            None => Ok(Self::Ordinary(Vec::new())),
        }
    }

    fn as_slice(&self) -> &[T] {
        match self {
            Self::Ordinary(rows) => rows,
            Self::Exact(rows) => rows.as_slice(),
        }
    }

    fn as_mut_slice(&mut self) -> &mut [T] {
        match self {
            Self::Ordinary(rows) => rows,
            Self::Exact(rows) => rows.as_mut_slice(),
        }
    }

    fn insert(&mut self, position: usize, row: T) -> Result<(), crate::resource::ResourceBudgetError> {
        match self {
            Self::Ordinary(rows) => {
                rows.insert(position, row);
                Ok(())
            }
            Self::Exact(rows) => rows.try_insert(position, row),
        }
    }

    fn push(&mut self, row: T) -> Result<(), crate::resource::ResourceBudgetError> {
        self.insert(self.as_slice().len(), row)
    }
}

struct JavaDeclarationIndex<K, V> {
    groups: JavaIndexRows<(K, JavaIndexRows<V>)>,
    governor: Option<crate::resource::ResourceGovernor>,
}

impl<K: std::fmt::Debug, V: std::fmt::Debug> std::fmt::Debug for JavaDeclarationIndex<K, V> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.groups.fmt(formatter)
    }
}

impl<K, V> Default for JavaDeclarationIndex<K, V> {
    fn default() -> Self {
        Self { groups: JavaIndexRows::Ordinary(Vec::new()), governor: None }
    }
}

impl<K: Ord, V> JavaDeclarationIndex<K, V> {
    fn new(governor: Option<&crate::resource::ResourceGovernor>) -> Result<Self, crate::resource::ResourceBudgetError> {
        Ok(Self { groups: JavaIndexRows::new(governor, "java-declaration-index-keys")?, governor: governor.cloned() })
    }

    fn get<Q: Ord + ?Sized>(&self, key: &Q) -> Option<&[V]>
    where
        K: std::borrow::Borrow<Q>,
    {
        self.groups.as_slice().binary_search_by(|(existing, _)| existing.borrow().cmp(key)).ok()
            .map(|index| self.groups.as_slice()[index].1.as_slice())
    }

    fn push(&mut self, key: K, value: V) -> Result<(), crate::resource::ResourceBudgetError> {
        let position = self.groups.as_slice().binary_search_by(|(existing, _)| existing.cmp(&key));
        match position {
            Ok(index) => self.groups.as_mut_slice()[index].1.push(value),
            Err(index) => {
                let mut values = JavaIndexRows::new(self.governor.as_ref(), "java-declaration-index-values")?;
                values.push(value)?;
                self.groups.insert(index, (key, values))
            }
        }
    }
}

#[derive(Debug, Default)]
struct JavaWorkspaceModel {
    files_by_path: FileExportSummaries<JavaParsedFile>,
    types_by_fqn: JavaDeclarationIndex<String, TypeEntry>,
    types_by_pkg: JavaDeclarationIndex<String, TypeEntry>,
    callables_by_owner: JavaDeclarationIndex<(TypeIdentity, String), CallableEntry>,
    fields_by_owner: JavaDeclarationIndex<(TypeIdentity, String), FieldEntry>,
    heritage_by_owner: JavaDeclarationIndex<TypeIdentity, JavaHeritageSpec>,
    jpms_by_module_name: BTreeMap<String, JpmsRootInfo>,
    jpms_by_root_id: BTreeMap<String, String>,
    supertypes_memo: std::cell::RefCell<SupertypesMemo>,
}

type SupertypeResult = (Vec<TypeIdentity>, bool, DependencyKeySet, DependencyKeySet);

#[derive(Default)]
struct SupertypesMemo {
    entries: BTreeMap<TypeIdentity, MemoEntry>,
    fifo: VecDeque<TypeIdentity>,
    budget: Option<crate::resource::ResourceGovernor>,
    bytes: u64,
}

struct MemoEntry {
    result: SupertypeResult,
    bytes: u64,
    _reservation: Option<crate::resource::AdmissionGuard>,
}

impl std::fmt::Debug for SupertypesMemo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SupertypesMemo")
            .field("entries", &self.entries.len())
            .field("bytes", &self.bytes)
            .finish()
    }
}

impl SupertypesMemo {
    fn set_budget(&mut self, gov: &crate::resource::ResourceGovernor) {
        self.budget = Some(gov.clone());
    }

    fn get(&self, key: &TypeIdentity) -> Option<&SupertypeResult> {
        self.entries.get(key).map(|entry| &entry.result)
    }

    fn insert(
        &mut self,
        key: &TypeIdentity,
        order: &[TypeIdentity],
        complete: bool,
        deps: DependencyKeySet,
        waiters: DependencyKeySet,
    ) {
        let (bytes, reservation) = if let Some(gov) = &mut self.budget {
            use crate::resource::CapacityClass;
            let limit = gov.config().max_memo_bytes as u64;
            // Charge two owned keys plus the tree/deque slots and all owned
            // copies of the result strings. The allocator tripwire observes
            // internal container overhead at the enclosing batch boundary.
            let key_bytes = (key.file_path.len() + key.fqn.len()) as u64;
            let mut bytes = 512u64.saturating_add(key_bytes.saturating_mul(2));
            for id in order {
                bytes = bytes.saturating_add(64 + (id.file_path.len() + id.fqn.len()) as u64);
            }
            let mut owned_bytes = bytes;
            for keys in [&deps, &waiters] {
                for text in keys.keys() {
                    let entry = 64 + text.len() as u64;
                    bytes = bytes.saturating_add(entry);
                    if !keys.is_exact() {
                        owned_bytes = owned_bytes.saturating_add(entry);
                    }
                }
            }
            if bytes > limit {
                return;
            }
            while self.bytes > limit - bytes {
                let Some(old) = self.fifo.pop_front() else { return };
                if let Some(entry) = self.entries.remove(&old) {
                    self.bytes -= entry.bytes;
                }
            }
            let Ok(reservation) = gov.try_admit_guard(
                CapacityClass::TransientWorking, "compact-builder", "java-supertypes-memo", owned_bytes,
            ) else { return };
            if self.fifo.try_reserve(1).is_err() {
                return;
            }
            self.fifo.push_back(key.clone());
            self.bytes += bytes;
            (bytes, Some(reservation))
        } else {
            (0, None)
        };
        let result = (order.to_vec(), complete, deps, waiters);
        self.entries.insert(key.clone(), MemoEntry { result, bytes, _reservation: reservation });
    }
}

#[cfg(test)]
#[test]
fn supertypes_memo_releases_governed_ownership_on_eviction_and_drop() {
    use crate::resource::{ResourceBudgetConfig, ResourceGovernor};

    let governor = ResourceGovernor::new(ResourceBudgetConfig {
        max_memo_bytes: 768,
        ..ResourceBudgetConfig::default()
    });
    let empty = || DependencyKeySet::new(None, "java-memo-dependencies").unwrap();
    let mut memo = SupertypesMemo::default();
    memo.set_budget(&governor);
    let a = TypeIdentity { file_path: "A.java".into(), fqn: "A".into() };
    let b = TypeIdentity { file_path: "B.java".into(), fqn: "B".into() };
    memo.insert(&a, std::slice::from_ref(&b), true, empty(), empty());
    let retained = governor.ledger_snapshot().transient_working_bytes;
    assert!(retained > 0);
    assert_eq!(memo.get(&a).unwrap().0.as_slice(), std::slice::from_ref(&b));

    let too_large = vec![b.clone(); 16];
    memo.insert(&b, &too_large, true, empty(), empty());
    assert!(memo.get(&b).is_none());
    assert_eq!(governor.ledger_snapshot().transient_working_bytes, retained);
    memo.insert(&b, std::slice::from_ref(&a), true, empty(), empty());
    assert!(memo.get(&a).is_none());
    assert!(memo.get(&b).is_some());
    assert_eq!(governor.ledger_snapshot().transient_working_bytes, retained);
    drop(memo);
    assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
}


type JavaDependencyFailure = std::cell::RefCell<Option<crate::resource::ResourceBudgetError>>;

// Semantic lookups keep their existing result types. This collector records
// the first allocation failure, and the file resolver returns it before
// emitting a row or transferring its dependency state.
struct JavaDependencyKeys<'a> {
    rows: Option<DependencyKeySet>,
    failure: &'a JavaDependencyFailure,
}

impl<'a> JavaDependencyKeys<'a> {
    fn new(
        governor: Option<&crate::resource::ResourceGovernor>, resource: &'static str,
        failure: &'a JavaDependencyFailure,
    ) -> Self {
        if failure.borrow().is_some() {
            return Self { rows: None, failure };
        }
        let mut governor = governor.cloned();
        let rows = match DependencyKeySet::new(governor.as_mut(), resource) {
            Ok(rows) => Some(rows),
            Err(error) => {
                failure.replace(Some(error));
                None
            }
        };
        Self { rows, failure }
    }

    fn record(&mut self, parts: &[&str]) {
        if self.failure.borrow().is_some() {
            return;
        }
        if let Some(rows) = self.rows.as_mut() {
            if let Err(error) = rows.record(parts) {
                self.failure.replace(Some(error));
            }
        }
    }

    fn copy_from(&mut self, rows: &DependencyKeySet) {
        for key in rows.keys() {
            self.record(&[key]);
        }
    }

    fn local(&self, resource: &'static str) -> Self {
        Self::new(self.rows.as_ref().and_then(DependencyKeySet::governor), resource, self.failure)
    }

    fn exact_governor(&self) -> Option<&crate::resource::ResourceGovernor> {
        self.rows.as_ref().and_then(DependencyKeySet::governor)
            .filter(|owner| owner.uses_exact_vec_layouts())
    }

    fn record_failure(&self, error: crate::resource::ResourceBudgetError) {
        if self.failure.borrow().is_none() {
            self.failure.replace(Some(error));
        }
    }

}

fn fqn_for_type(pkg: Option<&str>, qname: &str) -> String {
    match pkg {
        Some(p) if !p.is_empty() => format!("{p}.{qname}"),
        _ => qname.to_string(),
    }
}

fn top_level_of_qname(qname: &str) -> &str {
    qname.split('.').next().unwrap_or(qname)
}

impl JavaWorkspaceModel {
    fn from_parsed_files(files: &BTreeMap<String, JavaFileCacheEntry>) -> Self {
        Self::from_declarations(FileExportSummaries::from_unmetered(
            files.iter().map(|(path, file)| (path.clone(), file.parsed.clone())),
        ), None).expect("unmetered Java declaration index")
    }

    fn from_declarations(
        files: FileExportSummaries<JavaParsedFile>, governor: Option<&crate::resource::ResourceGovernor>,
    ) -> Result<Self, crate::resource::ResourceBudgetError> {
        let exact = governor.filter(|owner| owner.uses_exact_vec_layouts());
        let mut model = Self {
            types_by_fqn: JavaDeclarationIndex::new(exact)?,
            types_by_pkg: JavaDeclarationIndex::new(exact)?,
            callables_by_owner: JavaDeclarationIndex::new(exact)?,
            fields_by_owner: JavaDeclarationIndex::new(exact)?,
            heritage_by_owner: JavaDeclarationIndex::new(exact)?,
            ..Self::default()
        };
        for (rel, parsed) in files.iter() {
            if let Some(jm) = &parsed.ext.jpms_module {
                model.jpms_by_root_id.insert(
                    parsed.root.root_id.clone(),
                    jm.module_name.clone(),
                );
                model.jpms_by_module_name.insert(
                    jm.module_name.clone(),
                    JpmsRootInfo {
                        module_file: rel.clone(),
                        info: jm.clone(),
                        readable_modules: BTreeSet::new(),
                    },
                );
            }
            let pkg_opt = parsed.ext.package_name.as_deref();
            for sym in &parsed.ext.symbols {
                match sym.kind.as_str() {
                    "class" | "interface" | "enum" | "record" | "annotation" => {
                        let fqn = fqn_for_type(pkg_opt, &sym.qualified_name);
                        let te = TypeEntry {
                            file_path: rel.clone(),
                            root: parsed.root.clone(),
                            package_name: parsed.ext.package_name.clone(),
                            fqn: fqn.clone(),
                            node_key: sym.key.to_canonical_string(),
                            visibility: sym.modifiers.visibility,
                            stability: sym.identity_stability,
                            has_parse_error: sym.has_parse_error,
                        };
                        model.types_by_fqn.push(fqn, te.clone())?;
                        model.types_by_pkg.push(parsed.ext.package_name.clone().unwrap_or_default(), te)?;
                    }
                    "method" | "constructor" => {
                        if let Some(cont) = &sym.container {
                            let owner_fqn = fqn_for_type(pkg_opt, cont);
                            let owner_id = TypeIdentity {
                                file_path: rel.clone(),
                                fqn: owner_fqn.clone(),
                            };
                            model.callables_by_owner.push((owner_id, sym.name.clone()), CallableEntry {
                                    file_path: rel.clone(),
                                    root: parsed.root.clone(),
                                    package_name: parsed.ext.package_name.clone(),
                                    top_level_owner: top_level_of_qname(cont).to_string(),
                                    owner_fqn,
                                    sym: sym.clone(),
                            })?;
                        }
                    }
                    "field" | "enum_constant" => {
                        if let Some(cont) = &sym.container {
                            let owner_fqn = fqn_for_type(pkg_opt, cont);
                            let owner_id = TypeIdentity {
                                file_path: rel.clone(),
                                fqn: owner_fqn.clone(),
                            };
                            model.fields_by_owner.push((owner_id, sym.name.clone()), FieldEntry {
                                    file_path: rel.clone(),
                                    root: parsed.root.clone(),
                                    package_name: parsed.ext.package_name.clone(),
                                    top_level_owner: top_level_of_qname(cont).to_string(),
                                    owner_fqn,
                                    sym: sym.clone(),
                            })?;
                        }
                    }
                    _ => {}
                }
            }
            for h in &parsed.ext.heritage {
                let owner_fqn = fqn_for_type(pkg_opt, &h.owner_qualified_name);
                let owner_id = TypeIdentity {
                    file_path: rel.clone(),
                    fqn: owner_fqn,
                };
                model.heritage_by_owner.push(owner_id, h.clone())?;
            }
        }
        model.files_by_path = files;

        // Compute JPMS transitive readability closure (direct requires + requires transitive)
        let mod_names: Vec<String> = model.jpms_by_module_name.keys().cloned().collect();
        for mname in mod_names {
            let mut visited = BTreeSet::new();
            let mut queue = VecDeque::new();
            visited.insert(mname.clone());
            if let Some(info) = model.jpms_by_module_name.get(&mname) {
                for req in &info.info.requires {
                    if visited.insert(req.module_name.clone()) {
                        queue.push_back(req.module_name.clone());
                    }
                }
            }
            while let Some(cur) = queue.pop_front() {
                if let Some(cur_info) = model.jpms_by_module_name.get(&cur) {
                    for req in &cur_info.info.requires {
                        if req.is_transitive && visited.insert(req.module_name.clone()) {
                            queue.push_back(req.module_name.clone());
                        }
                    }
                }
            }
            if let Some(entry) = model.jpms_by_module_name.get_mut(&mname) {
                entry.readable_modules = visited;
            }
        }

        Ok(model)
    }

    fn effective_jpms_sig_for_root(&self, root_id: &str) -> String {
        let Some(mod_name) = self.jpms_by_root_id.get(root_id) else {
            return String::new();
        };
        let Some(jm) = self.jpms_by_module_name.get(mod_name) else {
            return mod_name.clone();
        };
        format!("{mod_name}:{:?}", jm.readable_modules)
    }

    fn check_type_visibility(
        &self,
        consumer: &JavaRootIdentity,
        provider: &TypeEntry,
        deps: &mut JavaDependencyKeys<'_>,
    ) -> Result<(), UnresolvedRefReason> {
        if consumer.root_id == provider.root.root_id {
            return Ok(());
        }
        if consumer.module_root == provider.root.module_root {
            if consumer.kind == JavaSourceRootKind::Test
                && provider.root.kind == JavaSourceRootKind::Main
            {
                return Ok(());
            }
            return Err(UnresolvedRefReason::UnsupportedBuildConfig {
                detail: format!(
                    "source-root boundary blocks {:?} -> {:?}",
                    consumer.kind, provider.root.kind
                ),
            });
        }
        // Cross-module: require JPMS module-info on both roots + readability + exports
        let Some(cons_mod_name) = self.jpms_by_root_id.get(&consumer.root_id) else {
            return Err(UnresolvedRefReason::UnsupportedBuildConfig {
                detail: format!("unlinked module root '{}'", consumer.module_root),
            });
        };
        let Some(prov_mod_name) = self.jpms_by_root_id.get(&provider.root.root_id) else {
            return Err(UnresolvedRefReason::UnsupportedBuildConfig {
                detail: format!("provider root '{}' has no JPMS module-info", provider.root.module_root),
            });
        };
        let Some(cons_jpms) = self.jpms_by_module_name.get(cons_mod_name) else {
            return Err(UnresolvedRefReason::UnsupportedBuildConfig {
                detail: format!("missing JPMS info for '{cons_mod_name}'"),
            });
        };
        let Some(prov_jpms) = self.jpms_by_module_name.get(prov_mod_name) else {
            return Err(UnresolvedRefReason::UnsupportedBuildConfig {
                detail: format!("missing JPMS info for '{prov_mod_name}'"),
            });
        };
        deps.record(&[&cons_jpms.module_file]);
        deps.record(&[&prov_jpms.module_file]);

        if !cons_jpms.readable_modules.contains(prov_mod_name) {
            return Err(UnresolvedRefReason::UnsupportedBuildConfig {
                detail: format!("JPMS module '{cons_mod_name}' does not read '{prov_mod_name}'"),
            });
        }
        let prov_pkg = provider.package_name.as_deref().unwrap_or("");
        let exported = prov_jpms.info.exports.iter().any(|exp| {
            exp.package_name == prov_pkg
                && (exp.to_modules.is_empty() || exp.to_modules.iter().any(|m| m == cons_mod_name))
        });
        if !exported {
            return Err(UnresolvedRefReason::UnsupportedBuildConfig {
                detail: format!(
                    "package '{prov_pkg}' is not exported by JPMS module '{prov_mod_name}' to '{cons_mod_name}'"
                ),
            });
        }
        if provider.visibility != JavaVisibility::Public {
            return Err(UnresolvedRefReason::UnsupportedBuildConfig {
                detail: format!("type '{}' is not public across module boundary", provider.fqn),
            });
        }
        Ok(())
    }
}

fn enclosing_qname_prefixes(qname: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut acc = String::new();
    for seg in qname.split('.') {
        if seg.is_empty() {
            continue;
        }
        if !acc.is_empty() {
            acc.push('.');
        }
        acc.push_str(seg);
        out.push(acc.clone());
    }
    out
}

#[derive(Debug, Clone)]
enum TypeLookupOutcome {
    Resolved(TypeEntry),
    ExternalCoreJavaLang(String),
    Unresolved(UnresolvedRefReason),
}

fn resolve_type_name(
    model: &JavaWorkspaceModel,
    file: &JavaParsedFile,
    enclosing_type_qnames: &[String],
    raw_type: &str,
    deps: &mut JavaDependencyKeys<'_>,
    waiters: &mut JavaDependencyKeys<'_>,
) -> TypeLookupOutcome {
    let clean = raw_type.trim();
    if clean.is_empty() {
        return TypeLookupOutcome::Unresolved(UnresolvedRefReason::UnboundName);
    }

    // Qualified name lookup (contains '.')
    if clean.contains('.') {
        if let Some(cands) = model.types_by_fqn.get(clean) {
            let mut visible = Vec::new();
            let mut blocked_reason: Option<UnresolvedRefReason> = None;
            for te in cands {
                match model.check_type_visibility(&file.root, te, deps) {
                    Ok(()) => visible.push(te),
                    Err(r) => blocked_reason = Some(r),
                }
            }
            if visible.len() == 1 {
                deps.record(&[&visible[0].file_path]);
                return TypeLookupOutcome::Resolved(visible[0].clone());
            }
            if visible.len() > 1 {
                for t in &visible {
                    deps.record(&[&t.file_path]);
                    waiters.record(&["fqn:", &t.fqn]);
                }
                return TypeLookupOutcome::Unresolved(UnresolvedRefReason::AmbiguousTarget {
                    candidates: visible.into_iter().map(|t| t.node_key.clone()).collect(),
                });
            }
            if let Some(r) = blocked_reason {
                return TypeLookupOutcome::Unresolved(r);
            }
        }
        if clean.starts_with("java.lang.") {
            return TypeLookupOutcome::ExternalCoreJavaLang(clean.to_string());
        }
        waiters.record(&["fqn:", clean]);
        return TypeLookupOutcome::Unresolved(UnresolvedRefReason::ExternalOrMissingModule);
    }

    // 1. Enclosing lexical types (innermost to outermost, strictly in current file)
    let pkg_opt = file.ext.package_name.as_deref();
    for enc_qn in enclosing_type_qnames.iter().rev() {
        let nested_fqn = fqn_for_type(pkg_opt, &format!("{enc_qn}.{clean}"));
        if let Some(cands) = model.types_by_fqn.get(&nested_fqn) {
            if let Some(hit) = cands.iter().find(|c| c.file_path == file.rel_path) {
                deps.record(&[&hit.file_path]);
                return TypeLookupOutcome::Resolved(hit.clone());
            }
        }
        let self_fqn = fqn_for_type(pkg_opt, enc_qn);
        if enc_qn.rsplit('.').next() == Some(clean) {
            if let Some(cands) = model.types_by_fqn.get(&self_fqn) {
                if let Some(hit) = cands.iter().find(|c| c.file_path == file.rel_path) {
                    deps.record(&[&hit.file_path]);
                    return TypeLookupOutcome::Resolved(hit.clone());
                }
            }
        }
    }

    // 2. Single-type imports (non-static, non-wildcard)
    let single_matches: Vec<&JavaImportSpec> = file
        .ext
        .imports
        .iter()
        .filter(|i| !i.is_static && !i.is_wildcard && i.raw_path.rsplit('.').next() == Some(clean))
        .collect();
    if single_matches.len() > 1 {
        return TypeLookupOutcome::Unresolved(UnresolvedRefReason::AmbiguousTarget {
            candidates: single_matches.iter().map(|i| i.raw_path.clone()).collect(),
        });
    }
    if let Some(imp) = single_matches.first() {
        if let Some(cands) = model.types_by_fqn.get(&imp.raw_path) {
            let mut visible = Vec::new();
            let mut blocked = None;
            for te in cands {
                match model.check_type_visibility(&file.root, te, deps) {
                    Ok(()) => visible.push(te),
                    Err(r) => blocked = Some(r),
                }
            }
            if visible.len() == 1 {
                deps.record(&[&visible[0].file_path]);
                return TypeLookupOutcome::Resolved(visible[0].clone());
            }
            if visible.len() > 1 {
                for t in &visible {
                    deps.record(&[&t.file_path]);
                    waiters.record(&["fqn:", &t.fqn]);
                }
                return TypeLookupOutcome::Unresolved(UnresolvedRefReason::AmbiguousTarget {
                    candidates: visible.into_iter().map(|t| t.node_key.clone()).collect(),
                });
            }
            if let Some(r) = blocked {
                return TypeLookupOutcome::Unresolved(r);
            }
        }
        if imp.raw_path.starts_with("java.lang.") {
            return TypeLookupOutcome::ExternalCoreJavaLang(imp.raw_path.clone());
        }
        waiters.record(&["fqn:", &imp.raw_path]);
        return TypeLookupOutcome::Unresolved(UnresolvedRefReason::ExternalOrMissingModule);
    }

    // 3. Same-package visible types (shadows on-demand imports including java.lang.*).
    // The exact FQN identifies the top-level declaration directly.
    let my_pkg = file.ext.package_name.as_deref().unwrap_or("");
    if let Some(top_level_types) = model.types_by_fqn.get(&fqn_for_type(Some(my_pkg), clean)) {
        let same_pkg: Vec<&TypeEntry> = top_level_types.iter()
            .filter(|t| t.package_name.as_deref().unwrap_or("") == my_pkg
                && model.check_type_visibility(&file.root, t, deps).is_ok())
            .collect();
        if same_pkg.len() == 1 {
            deps.record(&[&same_pkg[0].file_path]);
            return TypeLookupOutcome::Resolved(same_pkg[0].clone());
        }
        if same_pkg.len() > 1 {
            for t in &same_pkg {
                deps.record(&[&t.file_path]);
                waiters.record(&["fqn:", &t.fqn]);
            }
            return TypeLookupOutcome::Unresolved(UnresolvedRefReason::AmbiguousTarget {
                candidates: same_pkg.into_iter().map(|t| t.node_key.clone()).collect(),
            });
        }
    }

    // 4. On-demand tier: explicit non-static wildcards + implicit java.lang.* (D4 equal footing!)
    let mut ondemand_workspace_cands: Vec<&TypeEntry> = Vec::new();
    let mut unknown_wildcard_present = false;
    for imp in file
        .ext
        .imports
        .iter()
        .filter(|i| !i.is_static && i.is_wildcard)
    {
        waiters.record(&["wild:", &imp.raw_path]);
        if let Some(pkg_types) = model.types_by_pkg.get(&imp.raw_path) {
            for te in pkg_types {
                let rel_qname = te
                    .fqn
                    .strip_prefix(&imp.raw_path)
                    .unwrap_or(&te.fqn)
                    .trim_start_matches('.');
                if !rel_qname.contains('.')
                    && rel_qname == clean
                    && model.check_type_visibility(&file.root, te, deps).is_ok()
                {
                    ondemand_workspace_cands.push(te);
                }
            }
        } else {
            unknown_wildcard_present = true;
        }
    }

    let is_core_java_lang = CORE_JAVA_LANG_TYPES.contains(&clean);
    if is_core_java_lang && !ondemand_workspace_cands.is_empty() {
        for t in &ondemand_workspace_cands {
            deps.record(&[&t.file_path]);
        }
        let mut cands: Vec<String> = ondemand_workspace_cands
            .into_iter()
            .map(|t| t.node_key.clone())
            .collect();
        cands.push(format!("java.lang.{clean}"));
        return TypeLookupOutcome::Unresolved(UnresolvedRefReason::AmbiguousTarget {
            candidates: cands,
        });
    }
    if ondemand_workspace_cands.len() > 1 {
        for t in &ondemand_workspace_cands {
            deps.record(&[&t.file_path]);
        }
        return TypeLookupOutcome::Unresolved(UnresolvedRefReason::AmbiguousTarget {
            candidates: ondemand_workspace_cands
                .into_iter()
                .map(|t| t.node_key.clone())
                .collect(),
        });
    }
    if ondemand_workspace_cands.len() == 1 {
        if unknown_wildcard_present && !is_core_java_lang {
            return TypeLookupOutcome::Unresolved(UnresolvedRefReason::WildcardSourceUnavailable);
        }
        let hit = ondemand_workspace_cands.into_iter().next().unwrap();
        deps.record(&[&hit.file_path]);
        return TypeLookupOutcome::Resolved(hit.clone());
    }
    if is_core_java_lang {
        return TypeLookupOutcome::ExternalCoreJavaLang(format!("java.lang.{clean}"));
    }
    if unknown_wildcard_present {
        return TypeLookupOutcome::Unresolved(UnresolvedRefReason::WildcardSourceUnavailable);
    }

    waiters.record(&["type:", my_pkg, ":", clean]);
    TypeLookupOutcome::Unresolved(UnresolvedRefReason::UnboundName)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArgApp {
    ProvenExact,
    ProvenSubtype,
    Potentially,
    Inapplicable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ResolvedBaseType {
    Primitive(String),
    WorkspaceType {
        fqn: String,
        file_path: String,
    },
    CoreJavaLang(String),
    TypeVariable(String),
    Uncertain,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedJavaType {
    base: ResolvedBaseType,
    dims: u8,
    has_generic_args: bool,
}

fn is_primitive_keyword(s: &str) -> bool {
    matches!(
        s,
        "byte" | "short" | "char" | "int" | "long" | "float" | "double" | "boolean"
    )
}

fn collect_type_params_for_enclosing(
    file: &JavaParsedFile,
    enclosing_qnames: &[String],
    extra_sym: Option<&JavaSymbol>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let Some(s) = extra_sym {
        for tp in &s.type_params {
            out.insert(tp.name.clone());
        }
        if s.modifiers.is_static {
            return out;
        }
    }
    let stops_enclosing = |s: &JavaSymbol| {
        s.modifiers.is_static
            || matches!(
                s.kind.as_str(),
                "interface" | "enum" | "record" | "annotation"
            )
    };
    for q in enclosing_qnames.iter().rev() {
        let mut crossed_static_boundary = false;
        for s in &file.ext.symbols {
            if &s.qualified_name == q {
                for tp in &s.type_params {
                    out.insert(tp.name.clone());
                }
                if stops_enclosing(s) {
                    crossed_static_boundary = true;
                }
            }
        }
        if crossed_static_boundary {
            break;
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn resolve_type_spec_in_file(
    model: &JavaWorkspaceModel,
    file: &JavaParsedFile,
    enclosing_qnames: &[String],
    type_params: &BTreeSet<String>,
    raw_type_str: &str,
    extra_dims: u8,
    deps: &mut JavaDependencyKeys<'_>,
    waiters: &mut JavaDependencyKeys<'_>,
) -> ResolvedJavaType {
    let mut s = raw_type_str.trim();
    let mut dims = extra_dims;
    while s.ends_with("[]") {
        s = s[..s.len() - 2].trim();
        dims = dims.saturating_add(1);
    }
    let has_generic_args = s.contains('<');
    let base_raw = s.split('<').next().unwrap_or(s).trim();
    let base = if base_raw.is_empty() {
        ResolvedBaseType::Uncertain
    } else if is_primitive_keyword(base_raw) {
        ResolvedBaseType::Primitive(base_raw.to_string())
    } else if type_params.contains(base_raw) {
        ResolvedBaseType::TypeVariable(base_raw.to_string())
    } else {
        match resolve_type_name(model, file, enclosing_qnames, base_raw, deps, waiters) {
            TypeLookupOutcome::Resolved(te) => ResolvedBaseType::WorkspaceType {
                fqn: te.fqn,
                file_path: te.file_path,
            },
            TypeLookupOutcome::ExternalCoreJavaLang(q) => ResolvedBaseType::CoreJavaLang(q),
            TypeLookupOutcome::Unresolved(_) => ResolvedBaseType::Uncertain,
        }
    };
    ResolvedJavaType {
        base,
        dims,
        has_generic_args,
    }
}

fn resolve_java_type_spec(
    model: &JavaWorkspaceModel,
    file: &JavaParsedFile,
    enclosing_qnames: &[String],
    type_params: &BTreeSet<String>,
    ts: &JavaTypeSpec,
    deps: &mut JavaDependencyKeys<'_>,
    waiters: &mut JavaDependencyKeys<'_>,
) -> ResolvedJavaType {
    let has_generic_args = ts.normalized_source.contains('<');
    let base_raw = ts
        .base_raw_type
        .split('<')
        .next()
        .unwrap_or(&ts.base_raw_type)
        .trim();
    let base = if base_raw.is_empty() {
        ResolvedBaseType::Uncertain
    } else if ts.is_primitive || is_primitive_keyword(base_raw) {
        ResolvedBaseType::Primitive(base_raw.to_string())
    } else if type_params.contains(base_raw) {
        ResolvedBaseType::TypeVariable(base_raw.to_string())
    } else {
        match resolve_type_name(model, file, enclosing_qnames, base_raw, deps, waiters) {
            TypeLookupOutcome::Resolved(te) => ResolvedBaseType::WorkspaceType {
                fqn: te.fqn,
                file_path: te.file_path,
            },
            TypeLookupOutcome::ExternalCoreJavaLang(q) => ResolvedBaseType::CoreJavaLang(q),
            TypeLookupOutcome::Unresolved(_) => ResolvedBaseType::Uncertain,
        }
    };
    ResolvedJavaType {
        base,
        dims: ts.array_dims,
        has_generic_args,
    }
}

fn is_primitive_widening(src: &str, dst: &str) -> bool {
    match src {
        "byte" => matches!(dst, "short" | "int" | "long" | "float" | "double"),
        "short" | "char" => matches!(dst, "int" | "long" | "float" | "double"),
        "int" => matches!(dst, "long" | "float" | "double"),
        "long" => matches!(dst, "float" | "double"),
        "float" => dst == "double",
        _ => false,
    }
}

fn wrapper_for_primitive(prim: &str) -> Option<&'static str> {
    match prim {
        "boolean" => Some("java.lang.Boolean"),
        "byte" => Some("java.lang.Byte"),
        "short" => Some("java.lang.Short"),
        "char" => Some("java.lang.Character"),
        "int" => Some("java.lang.Integer"),
        "long" => Some("java.lang.Long"),
        "float" => Some("java.lang.Float"),
        "double" => Some("java.lang.Double"),
        _ => None,
    }
}

fn unboxed_primitive_of_wrapper(wrapper_fqn: &str) -> Option<&'static str> {
    match wrapper_fqn {
        "java.lang.Boolean" => Some("boolean"),
        "java.lang.Byte" => Some("byte"),
        "java.lang.Short" => Some("short"),
        "java.lang.Character" => Some("char"),
        "java.lang.Integer" => Some("int"),
        "java.lang.Long" => Some("long"),
        "java.lang.Float" => Some("float"),
        "java.lang.Double" => Some("double"),
        _ => None,
    }
}

fn is_proven_type_convertible(
    model: &JavaWorkspaceModel,
    src: &ResolvedJavaType,
    dst: &ResolvedJavaType,
    deps: &mut JavaDependencyKeys<'_>,
    waiters: &mut JavaDependencyKeys<'_>,
) -> ArgApp {
    if src.has_generic_args || dst.has_generic_args {
        if src.dims != dst.dims && matches!(dst.base, ResolvedBaseType::Primitive(_)) {
            return ArgApp::Inapplicable;
        }
        return ArgApp::Potentially;
    }

    // Primitive source (dims == 0)
    if let ResolvedBaseType::Primitive(sp) = &src.base {
        if src.dims == 0 {
            if dst.dims > 0 {
                return ArgApp::Inapplicable;
            }
            return match &dst.base {
                ResolvedBaseType::Primitive(dp) => {
                    if sp == dp {
                        ArgApp::ProvenExact
                    } else if is_primitive_widening(sp, dp) {
                        ArgApp::ProvenSubtype
                    } else {
                        ArgApp::Inapplicable
                    }
                }
                ResolvedBaseType::WorkspaceType { .. } => ArgApp::Inapplicable,
                ResolvedBaseType::CoreJavaLang(q) => {
                    if wrapper_for_primitive(sp) == Some(q.as_str())
                        || (sp != "boolean" && q == "java.lang.Number")
                        || q == "java.lang.Object"
                        || q == "java.lang.Comparable"
                    {
                        ArgApp::Potentially
                    } else {
                        ArgApp::Inapplicable
                    }
                }
                ResolvedBaseType::TypeVariable(_) | ResolvedBaseType::Uncertain => {
                    // J-B-R03: unsupported boxing + reference conversion (e.g., int -> java.io.Serializable)
                    ArgApp::Potentially
                }
            };
        }
    }

    // Non-primitive source (dims > 0 or reference / uncertain / typevar)
    if matches!(
        src.base,
        ResolvedBaseType::Uncertain | ResolvedBaseType::TypeVariable(_)
    ) {
        if src.dims > 0 && dst.dims == 0 && matches!(dst.base, ResolvedBaseType::Primitive(_)) {
            return ArgApp::Inapplicable;
        }
        return ArgApp::Potentially;
    }

    if dst.dims == 0 {
        if let ResolvedBaseType::Primitive(dp) = &dst.base {
            if src.dims > 0 {
                return ArgApp::Inapplicable;
            }
            if let ResolvedBaseType::CoreJavaLang(q) = &src.base {
                if let Some(up) = unboxed_primitive_of_wrapper(q) {
                    if up == dp || is_primitive_widening(up, dp) {
                        return ArgApp::Potentially;
                    }
                }
            }
            return ArgApp::Inapplicable;
        }
    }

    if matches!(
        dst.base,
        ResolvedBaseType::Uncertain | ResolvedBaseType::TypeVariable(_)
    ) {
        if matches!(src.base, ResolvedBaseType::Primitive(_))
            && src.dims > 0
            && src.dims == dst.dims
        {
            return ArgApp::Inapplicable;
        }
        return if src.dims >= dst.dims {
            ArgApp::Potentially
        } else {
            ArgApp::Inapplicable
        };
    }

    if src.dims == dst.dims {
        if src.base == dst.base {
            return ArgApp::ProvenExact;
        }
        // R06: Equal-dimension primitive arrays (e.g., int[] vs Object[], int[] vs long[])
        // are NEVER subtypes of each other.
        if matches!(src.base, ResolvedBaseType::Primitive(_))
            || matches!(dst.base, ResolvedBaseType::Primitive(_))
        {
            return ArgApp::Inapplicable;
        }
        if matches!(&dst.base, ResolvedBaseType::CoreJavaLang(q) if q == "java.lang.Object") {
            return ArgApp::ProvenSubtype;
        }
        match (&src.base, &dst.base) {
            (
                ResolvedBaseType::WorkspaceType {
                    fqn: sfqn,
                    file_path: sfile_path,
                },
                ResolvedBaseType::WorkspaceType {
                    fqn: dfqn,
                    file_path: dfile_path,
                },
            ) => {
                let src_id = TypeIdentity {
                    file_path: sfile_path.clone(),
                    fqn: sfqn.clone(),
                };
                let dst_id = TypeIdentity {
                    file_path: dfile_path.clone(),
                    fqn: dfqn.clone(),
                };
                let (supers, disc_ok) =
                    collect_type_supertypes_bfs(model, &src_id, deps, waiters);
                if supers.contains(&dst_id) {
                    ArgApp::ProvenSubtype
                } else if disc_ok {
                    ArgApp::Inapplicable
                } else {
                    ArgApp::Potentially
                }
            }
            (
                ResolvedBaseType::WorkspaceType {
                    fqn: sfqn,
                    file_path: sfile_path,
                },
                ResolvedBaseType::CoreJavaLang(_),
            ) => {
                let src_id = TypeIdentity {
                    file_path: sfile_path.clone(),
                    fqn: sfqn.clone(),
                };
                let (_supers, disc_ok) =
                    collect_type_supertypes_bfs(model, &src_id, deps, waiters);
                if disc_ok {
                    ArgApp::Inapplicable
                } else {
                    ArgApp::Potentially
                }
            }
            (ResolvedBaseType::CoreJavaLang(_), ResolvedBaseType::WorkspaceType { .. }) => {
                ArgApp::Inapplicable
            }
            (ResolvedBaseType::CoreJavaLang(_), ResolvedBaseType::CoreJavaLang(_)) => {
                ArgApp::Potentially
            }
            _ => ArgApp::Potentially,
        }
    } else if src.dims > dst.dims {
        if matches!(
            &dst.base,
            ResolvedBaseType::CoreJavaLang(q)
                if q == "java.lang.Object" || q == "java.lang.Cloneable"
        ) {
            ArgApp::Potentially
        } else {
            ArgApp::Inapplicable
        }
    } else {
        ArgApp::Inapplicable
    }
}

struct JavaBodyLocals<'a> {
    bindings: Vec<(&'a str, &'a str)>,
    boundaries: Vec<usize>,
    _bindings: Option<crate::resource::AdmissionGuard>,
    _boundaries: Option<crate::resource::AdmissionGuard>,
}

impl<'a> JavaBodyLocals<'a> {
    fn new(
        events: &[JavaBodyEvent], governor: Option<&crate::resource::ResourceGovernor>,
    ) -> Result<Self, crate::resource::ResourceBudgetError> {
        let governor = governor.filter(|governor| governor.uses_exact_vec_layouts());
        const BINDINGS: &str = "java-resolver-local-bindings";
        const SCOPES: &str = "java-resolver-local-scope-boundaries";
        let mut depth = 0usize;
        let mut maximum_depth = 0;
        let mut binding_count = 0;
        if governor.is_some() {
            for event in events {
                match event {
                    JavaBodyEvent::ScopeEnter => {
                        depth = crate::partition_driver::add_work(depth, 1, SCOPES)?;
                        maximum_depth = maximum_depth.max(depth);
                    }
                    JavaBodyEvent::ScopeExit => depth = depth.saturating_sub(1),
                    JavaBodyEvent::LocalBind { .. } => {
                        binding_count = crate::partition_driver::add_work(binding_count, 1, BINDINGS)?;
                    }
                    _ => {}
                }
            }
        }
        let (bindings, _bindings) = java_body_local_rows(governor, binding_count, BINDINGS)?;
        let (boundaries, _boundaries) = java_body_local_rows(governor, maximum_depth, SCOPES)?;
        Ok(Self { bindings, boundaries, _bindings, _boundaries })
    }

    fn enter(&mut self) {
        self.boundaries.push(self.bindings.len());
    }

    fn exit(&mut self) {
        if let Some(start) = self.boundaries.pop() {
            self.bindings.truncate(start);
        }
    }

    fn bind(&mut self, name: &'a str, type_expr: &'a str) {
        self.bindings.push((name, type_expr));
    }

    fn get(&self, name: &str) -> Option<&'a str> {
        self.bindings.iter().rev().find(|(candidate, _)| *candidate == name)
            .map(|&(_, type_expr)| type_expr)
    }
}

fn java_body_local_rows<T>(
    governor: Option<&crate::resource::ResourceGovernor>, count: usize, resource: &'static str,
) -> Result<(Vec<T>, Option<crate::resource::AdmissionGuard>), crate::resource::ResourceBudgetError> {
    let Some(governor) = governor else { return Ok((Vec::new(), None)) };
    let admission = crate::partition_driver::admit_working_set(
        &mut governor.clone(), resource, &[(count, std::mem::size_of::<T>())],
    )?;
    let rows = crate::resource::allocate_admitted_vec(count, "compact-builder", resource)?;
    Ok((rows, Some(admission)))
}

#[allow(clippy::too_many_arguments)]
fn classify_arg_vs_param(
    arg: &JavaArgExpr,
    param_ty: &JavaTypeSpec,
    model: &JavaWorkspaceModel,
    caller_file: &JavaParsedFile,
    caller_enclosing_qnames: &[String],
    caller_type_params: &BTreeSet<String>,
    local_types: &JavaBodyLocals<'_>,
    cand_file: &JavaParsedFile,
    cand_enclosing_qnames: &[String],
    cand_type_params: &BTreeSet<String>,
    deps: &mut JavaDependencyKeys<'_>,
    waiters: &mut JavaDependencyKeys<'_>,
) -> ArgApp {
    let dst = resolve_java_type_spec(
        model,
        cand_file,
        cand_enclosing_qnames,
        cand_type_params,
        param_ty,
        deps,
        waiters,
    );

    let prim_ty = |p: &str| ResolvedJavaType {
        base: ResolvedBaseType::Primitive(p.to_string()),
        dims: 0,
        has_generic_args: false,
    };
    let core_ty = |q: &str| ResolvedJavaType {
        base: ResolvedBaseType::CoreJavaLang(q.to_string()),
        dims: 0,
        has_generic_args: false,
    };

    match arg {
        JavaArgExpr::NullLit => {
            if dst.dims == 0 && matches!(dst.base, ResolvedBaseType::Primitive(_)) {
                ArgApp::Inapplicable
            } else if matches!(
                dst.base,
                ResolvedBaseType::Uncertain | ResolvedBaseType::TypeVariable(_)
            ) {
                ArgApp::Potentially
            } else {
                ArgApp::ProvenSubtype
            }
        }
        JavaArgExpr::IntLit => {
            is_proven_type_convertible(model, &prim_ty("int"), &dst, deps, waiters)
        }
        JavaArgExpr::LongLit => {
            is_proven_type_convertible(model, &prim_ty("long"), &dst, deps, waiters)
        }
        JavaArgExpr::FloatLit => {
            is_proven_type_convertible(model, &prim_ty("float"), &dst, deps, waiters)
        }
        JavaArgExpr::DoubleLit => {
            is_proven_type_convertible(model, &prim_ty("double"), &dst, deps, waiters)
        }
        JavaArgExpr::BoolLit => {
            is_proven_type_convertible(model, &prim_ty("boolean"), &dst, deps, waiters)
        }
        JavaArgExpr::CharLit => {
            is_proven_type_convertible(model, &prim_ty("char"), &dst, deps, waiters)
        }
        JavaArgExpr::StringLit => {
            is_proven_type_convertible(model, &core_ty("java.lang.String"), &dst, deps, waiters)
        }
        JavaArgExpr::ArrayCreation { elem_type, dims } => {
            let src = resolve_type_spec_in_file(
                model,
                caller_file,
                caller_enclosing_qnames,
                caller_type_params,
                elem_type,
                *dims,
                deps,
                waiters,
            );
            is_proven_type_convertible(model, &src, &dst, deps, waiters)
        }
        JavaArgExpr::Ident(name) => {
            if let Some(loc_ty) = local_types.get(name) {
                let src = resolve_type_spec_in_file(
                    model,
                    caller_file,
                    caller_enclosing_qnames,
                    caller_type_params,
                    loc_ty,
                    0,
                    deps,
                    waiters,
                );
                is_proven_type_convertible(model, &src, &dst, deps, waiters)
            } else {
                ArgApp::Potentially
            }
        }
        JavaArgExpr::Unknown => ArgApp::Potentially,
    }
}

fn combine_arg_app(acc: ArgApp, next: ArgApp) -> ArgApp {
    match (acc, next) {
        (ArgApp::Inapplicable, _) | (_, ArgApp::Inapplicable) => ArgApp::Inapplicable,
        (ArgApp::Potentially, _) | (_, ArgApp::Potentially) => ArgApp::Potentially,
        (ArgApp::ProvenSubtype, _) | (_, ArgApp::ProvenSubtype) => ArgApp::ProvenSubtype,
        (ArgApp::ProvenExact, ArgApp::ProvenExact) => ArgApp::ProvenExact,
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_fixed_applicability(
    args: &[JavaArgExpr],
    cand: &CallableEntry,
    params: &[JavaParamSpec],
    model: &JavaWorkspaceModel,
    caller_file: &JavaParsedFile,
    caller_enclosing_qnames: &[String],
    caller_type_params: &BTreeSet<String>,
    local_types: &JavaBodyLocals<'_>,
    deps: &mut JavaDependencyKeys<'_>,
    waiters: &mut JavaDependencyKeys<'_>,
) -> ArgApp {
    if args.len() != params.len() {
        return ArgApp::Inapplicable;
    }
    let Some(cand_file) = model.files_by_path.get(&cand.file_path) else {
        return ArgApp::Potentially;
    };
    let cand_enc = cand
        .sym
        .container
        .as_deref()
        .map(enclosing_qname_prefixes)
        .unwrap_or_default();
    let cand_tps = collect_type_params_for_enclosing(cand_file, &cand_enc, Some(&cand.sym));
    let mut overall = ArgApp::ProvenExact;
    for (arg, param) in args.iter().zip(params.iter()) {
        let step = classify_arg_vs_param(
            arg,
            &param.ty,
            model,
            caller_file,
            caller_enclosing_qnames,
            caller_type_params,
            local_types,
            cand_file,
            &cand_enc,
            &cand_tps,
            deps,
            waiters,
        );
        overall = combine_arg_app(overall, step);
        if overall == ArgApp::Inapplicable {
            return ArgApp::Inapplicable;
        }
    }
    overall
}

#[allow(clippy::too_many_arguments)]
fn evaluate_expanded_varargs_applicability(
    args: &[JavaArgExpr],
    cand: &CallableEntry,
    params: &[JavaParamSpec],
    model: &JavaWorkspaceModel,
    caller_file: &JavaParsedFile,
    caller_enclosing_qnames: &[String],
    caller_type_params: &BTreeSet<String>,
    local_types: &JavaBodyLocals<'_>,
    deps: &mut JavaDependencyKeys<'_>,
    waiters: &mut JavaDependencyKeys<'_>,
) -> ArgApp {
    if params.is_empty() {
        return ArgApp::Inapplicable;
    }
    let fixed_count = params.len() - 1;
    if args.len() < fixed_count {
        return ArgApp::Inapplicable;
    }
    let Some(cand_file) = model.files_by_path.get(&cand.file_path) else {
        return ArgApp::Potentially;
    };
    let cand_enc = cand
        .sym
        .container
        .as_deref()
        .map(enclosing_qname_prefixes)
        .unwrap_or_default();
    let cand_tps = collect_type_params_for_enclosing(cand_file, &cand_enc, Some(&cand.sym));
    let mut overall = ArgApp::ProvenExact;
    for (arg, param) in args[..fixed_count].iter().zip(params[..fixed_count].iter()) {
        let step = classify_arg_vs_param(
            arg,
            &param.ty,
            model,
            caller_file,
            caller_enclosing_qnames,
            caller_type_params,
            local_types,
            cand_file,
            &cand_enc,
            &cand_tps,
            deps,
            waiters,
        );
        overall = combine_arg_app(overall, step);
        if overall == ArgApp::Inapplicable {
            return ArgApp::Inapplicable;
        }
    }
    let last_param = &params[fixed_count];
    let elem_dims = last_param.ty.array_dims.saturating_sub(1);
    let elem_ty = JavaTypeSpec {
        normalized_source: if elem_dims == 0 {
            last_param.ty.base_raw_type.clone()
        } else {
            format!(
                "{}{}",
                last_param.ty.base_raw_type,
                "[]".repeat(elem_dims as usize)
            )
        },
        base_raw_type: last_param.ty.base_raw_type.clone(),
        is_primitive: last_param.ty.is_primitive,
        array_dims: elem_dims,
    };
    for arg in &args[fixed_count..] {
        let step = classify_arg_vs_param(
            arg,
            &elem_ty,
            model,
            caller_file,
            caller_enclosing_qnames,
            caller_type_params,
            local_types,
            cand_file,
            &cand_enc,
            &cand_tps,
            deps,
            waiters,
        );
        overall = combine_arg_app(overall, step);
        if overall == ArgApp::Inapplicable {
            return ArgApp::Inapplicable;
        }
    }
    overall
}

fn type_has_parse_error(model: &JavaWorkspaceModel, id: &TypeIdentity) -> bool {
    model
        .types_by_fqn
        .get(&id.fqn)
        .and_then(|v| v.iter().find(|t| t.file_path == id.file_path))
        .is_some_and(|t| t.has_parse_error)
}

fn collect_type_supertypes_bfs(
    model: &JavaWorkspaceModel,
    start: &TypeIdentity,
    deps: &mut JavaDependencyKeys<'_>,
    waiters: &mut JavaDependencyKeys<'_>,
) -> (Vec<TypeIdentity>, bool) {
    if let Some((order, complete, memo_deps, memo_waiters)) =
        model.supertypes_memo.borrow().get(start)
    {
        deps.copy_from(memo_deps);
        waiters.copy_from(memo_waiters);
        return (order.clone(), *complete);
    }
    let mut local_deps = deps.local("java-memo-dependencies");
    let mut local_waiters = waiters.local("java-memo-waiters");
    let (order, complete) =
        collect_type_supertypes_bfs_uncached(model, start, &mut local_deps, &mut local_waiters);
    if let (Some(local_deps), Some(local_waiters)) = (local_deps.rows, local_waiters.rows) {
        deps.copy_from(&local_deps);
        waiters.copy_from(&local_waiters);
        if deps.failure.borrow().is_none() {
            model.supertypes_memo.borrow_mut().insert(start, &order, complete, local_deps, local_waiters);
        }
    }
    (order, complete)
}

fn collect_type_supertypes_bfs_uncached(
    model: &JavaWorkspaceModel,
    start: &TypeIdentity,
    deps: &mut JavaDependencyKeys<'_>,
    waiters: &mut JavaDependencyKeys<'_>,
) -> (Vec<TypeIdentity>, bool) {
    let mut order = vec![start.clone()];
    let mut visited = BTreeSet::new();
    visited.insert(start.clone());
    let mut queue = VecDeque::new();
    queue.push_back(start.clone());
    let mut discovery_complete = !type_has_parse_error(model, start);

    while let Some(cur) = queue.pop_front() {
        let Some(cur_file) = model.files_by_path.get(&cur.file_path) else {
            discovery_complete = false;
            continue;
        };
        if let Some(specs) = model.heritage_by_owner.get(&cur) {
            for h in specs {
                if !matches!(
                    h.kind,
                    JavaHeritageKind::ExtendsClass
                        | JavaHeritageKind::ImplementsInterface
                        | JavaHeritageKind::ExtendsInterface
                ) {
                    continue;
                }
                let raw_t = h.target_type.split('<').next().unwrap_or(&h.target_type).trim();
                let enc = enclosing_qname_prefixes(&h.owner_qualified_name);
                match resolve_type_name(model, cur_file, &enc, raw_t, deps, waiters) {
                    TypeLookupOutcome::Resolved(te) => {
                        if te.has_parse_error {
                            discovery_complete = false;
                        }
                        let next_id = te.id();
                        if visited.insert(next_id.clone()) {
                            order.push(next_id.clone());
                            queue.push_back(next_id);
                        }
                    }
                    TypeLookupOutcome::ExternalCoreJavaLang(_)
                    | TypeLookupOutcome::Unresolved(_) => {
                        discovery_complete = false;
                    }
                }
            }
        }
    }
    (order, discovery_complete)
}

fn collect_static_class_hierarchy_bfs(
    model: &JavaWorkspaceModel,
    start: &TypeIdentity,
    deps: &mut JavaDependencyKeys<'_>,
    waiters: &mut JavaDependencyKeys<'_>,
) -> (Vec<TypeIdentity>, bool) {
    let mut order = vec![start.clone()];
    let mut visited = BTreeSet::new();
    visited.insert(start.clone());
    let mut queue = VecDeque::new();
    queue.push_back(start.clone());
    let mut discovery_complete = !type_has_parse_error(model, start);

    while let Some(cur) = queue.pop_front() {
        let Some(cur_file) = model.files_by_path.get(&cur.file_path) else {
            discovery_complete = false;
            continue;
        };
        if let Some(specs) = model.heritage_by_owner.get(&cur) {
            let mut extends_count = 0usize;
            for h in specs {
                if h.kind != JavaHeritageKind::ExtendsClass {
                    continue;
                }
                extends_count += 1;
                if extends_count > 1 {
                    discovery_complete = false;
                }
                let raw_t = h.target_type.split('<').next().unwrap_or(&h.target_type).trim();
                let enc = enclosing_qname_prefixes(&h.owner_qualified_name);
                match resolve_type_name(model, cur_file, &enc, raw_t, deps, waiters) {
                    TypeLookupOutcome::Resolved(te) => {
                        if te.has_parse_error {
                            discovery_complete = false;
                        }
                        let next_id = te.id();
                        deps.record(&[&next_id.file_path]);
                        if visited.insert(next_id.clone()) {
                            order.push(next_id.clone());
                            queue.push_back(next_id);
                        }
                    }
                    TypeLookupOutcome::ExternalCoreJavaLang(_)
                    | TypeLookupOutcome::Unresolved(_) => {
                        discovery_complete = false;
                    }
                }
            }
        }
    }
    (order, discovery_complete)
}

#[derive(Clone, Copy)]
enum MemberAccessContext<'a> {
    SelfOrSuper { self_id: &'a TypeIdentity },
    StaticMember,
    ExplicitInstance { receiver_supers: &'a BTreeSet<TypeIdentity> },
    Constructor,
}

#[allow(clippy::too_many_arguments)]
fn check_member_accessibility(
    consumer_file: &JavaParsedFile,
    consumer_top_level: &str,
    enclosing_supers: &[(TypeIdentity, BTreeSet<TypeIdentity>)],
    ctx: MemberAccessContext<'_>,
    member_vis: JavaVisibility,
    member_is_static: bool,
    member_top_level: &str,
    member_owner_id: &TypeIdentity,
    member_pkg: Option<&str>,
    member_root: &JavaRootIdentity,
) -> bool {
    match member_vis {
        JavaVisibility::Public => true,
        JavaVisibility::Protected => {
            if consumer_file.ext.package_name.as_deref() == member_pkg
                && consumer_file.root.module_root == member_root.module_root
            {
                return true;
            }
            // JLS §6.6.2 cross-package protected access
            match ctx {
                MemberAccessContext::Constructor => false,
                MemberAccessContext::SelfOrSuper { self_id } => enclosing_supers
                    .iter()
                    .find(|(id, _)| id == self_id)
                    .is_some_and(|(_, supers)| supers.contains(member_owner_id)),
                MemberAccessContext::StaticMember => {
                    member_is_static
                        && enclosing_supers
                            .iter()
                            .any(|(_, supers)| supers.contains(member_owner_id))
                }
                MemberAccessContext::ExplicitInstance { receiver_supers } => {
                    if member_is_static {
                        enclosing_supers
                            .iter()
                            .any(|(_, supers)| supers.contains(member_owner_id))
                    } else {
                        enclosing_supers.iter().any(|(enc_id, enc_sup)| {
                            enc_sup.contains(member_owner_id)
                                && receiver_supers.contains(enc_id)
                        })
                    }
                }
            }
        }
        JavaVisibility::PackagePrivate => {
            consumer_file.ext.package_name.as_deref() == member_pkg
                && consumer_file.root.module_root == member_root.module_root
        }
        JavaVisibility::Private => {
            // J-C04: Enclosing top-level type boundary in same file
            consumer_file.rel_path == member_owner_id.file_path
                && consumer_top_level == member_top_level
        }
    }
}

struct JavaConcreteParams {
    values: Vec<ResolvedJavaType>,
    _admission: Option<crate::resource::AdmissionGuard>,
}

impl std::ops::Deref for JavaConcreteParams {
    type Target = [ResolvedJavaType];

    fn deref(&self) -> &Self::Target {
        &self.values
    }
}

impl PartialEq for JavaConcreteParams {
    fn eq(&self, other: &Self) -> bool {
        self.values == other.values
    }
}

fn resolve_callable_concrete_params(
    model: &JavaWorkspaceModel,
    cand: &CallableEntry,
    deps: &mut JavaDependencyKeys<'_>,
    waiters: &mut JavaDependencyKeys<'_>,
) -> Option<JavaConcreteParams> {
    if deps.failure.borrow().is_some() {
        return None;
    }
    let meta = cand.sym.callable.as_ref()?;
    let cand_file = model.files_by_path.get(&cand.file_path)?;
    let cand_enc = cand
        .sym
        .container
        .as_deref()
        .map(enclosing_qname_prefixes)
        .unwrap_or_default();
    let cand_tps = collect_type_params_for_enclosing(cand_file, &cand_enc, Some(&cand.sym));
    let governor = deps.exact_governor().cloned();
    let prepared = if governor.is_some() {
        java_body_local_rows(governor.as_ref(), meta.params.len(), "java-retained-parameter-rows")
    } else {
        Ok((Vec::with_capacity(meta.params.len()), None))
    };
    let mut retained = match prepared {
        Ok((values, admission)) => JavaConcreteParams { values, _admission: admission },
        Err(error) => {
            deps.record_failure(error);
            return None;
        }
    };
    for p in &meta.params {
        let rt = resolve_java_type_spec(
            model, cand_file, &cand_enc, &cand_tps, &p.ty, deps, waiters,
        );
        if deps.failure.borrow().is_some() || rt.has_generic_args {
            return None;
        }
        let mut terms = [(0, 0); 2];
        match &rt.base {
            ResolvedBaseType::WorkspaceType { fqn, file_path } => {
                terms = [(1, fqn.capacity()), (1, file_path.capacity())];
            }
            ResolvedBaseType::Primitive(text) | ResolvedBaseType::CoreJavaLang(text) => {
                terms[0] = (1, text.capacity());
            }
            ResolvedBaseType::Uncertain | ResolvedBaseType::TypeVariable(_) => return None,
        }
        if let (Some(mut governor), Some(owner)) = (governor.clone(), retained._admission.as_mut()) {
            // The query guard covers the current temporary result. Retain
            // these actual buffers before resolving the next parameter.
            match crate::partition_driver::admit_working_set(&mut governor, "java-retained-parameter-text", &terms) {
                Ok(pending) => owner.absorb(pending),
                Err(error) => {
                    deps.record_failure(error);
                    return None;
                }
            }
        }
        retained.values.push(rt);
    }
    Some(retained)
}

fn is_cand_at_least_as_specific(
    model: &JavaWorkspaceModel,
    a: &CallableEntry,
    b: &CallableEntry,
    deps: &mut JavaDependencyKeys<'_>,
    waiters: &mut JavaDependencyKeys<'_>,
) -> bool {
    let Some(pa) = resolve_callable_concrete_params(model, a, deps, waiters) else {
        return false;
    };
    let Some(pb) = resolve_callable_concrete_params(model, b, deps, waiters) else {
        return false;
    };
    if pa.len() != pb.len() {
        return false;
    }
    pa.iter().zip(pb.iter()).all(|(ta, tb)| {
        matches!(
            is_proven_type_convertible(model, ta, tb, deps, waiters),
            ArgApp::ProvenExact | ArgApp::ProvenSubtype
        )
    })
}

fn prune_proven_overrides<'a>(
    model: &JavaWorkspaceModel,
    raw_cands: Vec<&'a CallableEntry>,
    deps: &mut JavaDependencyKeys<'_>,
    waiters: &mut JavaDependencyKeys<'_>,
) -> Vec<&'a CallableEntry> {
    if raw_cands.len() <= 1 {
        return raw_cands;
    }
    let mut ancestry_owner: Option<crate::resource::AdmissionGuard> = None;
    let mut supers_by_owner: BTreeMap<TypeIdentity, BTreeSet<TypeIdentity>> = BTreeMap::new();
    let mut governor = deps.exact_governor().cloned();
    for &c in &raw_cands {
        let owner_id = c.owner_id();
        if let std::collections::btree_map::Entry::Vacant(e) = supers_by_owner.entry(owner_id) {
            let (supers, _) = collect_type_supertypes_bfs(model, e.key(), deps, waiters);
            if deps.failure.borrow().is_some() {
                return Vec::new();
            }
            if let Some(governor) = &mut governor {
                let reserve = (|| {
                    const RESOURCE: &str = "java-override-ancestry";
                    const ENTRY: usize = 12 * (std::mem::size_of::<TypeIdentity>() + std::mem::size_of::<usize>()) + 128;
                    let mut text = 0;
                    for item in std::iter::once(e.key()).chain(&supers) {
                        text = crate::partition_driver::add_work(text, item.file_path.capacity(), RESOURCE)?;
                        text = crate::partition_driver::add_work(text, item.fqn.capacity(), RESOURCE)?;
                    }
                    crate::partition_driver::admit_working_set(
                        governor, RESOURCE, &[
                            (supers.len(), ENTRY), (1, text), (1, ENTRY + 12 * std::mem::size_of::<BTreeSet<TypeIdentity>>()),
                        ],
                    )
                })();
                match reserve {
                    Ok(pending) => {
                        if let Some(owner) = &mut ancestry_owner {
                            owner.absorb(pending);
                        } else {
                            ancestry_owner = Some(pending);
                        }
                    }
                    Err(error) => {
                        deps.record_failure(error);
                        return Vec::new();
                    }
                }
            }
            e.insert(supers.into_iter().collect());
        }
    }

    let params_by_idx: Vec<Option<JavaConcreteParams>> = raw_cands
        .iter()
        .map(|c| resolve_callable_concrete_params(model, c, deps, waiters))
        .collect();

    let mut out = Vec::with_capacity(raw_cands.len());
    for (i, &base_c) in raw_cands.iter().enumerate() {
        let mut shadowed = false;
        if let Some(base_params) = &params_by_idx[i] {
            if !base_c.sym.modifiers.is_static
                && base_c.sym.modifiers.visibility != JavaVisibility::Private
            {
                let base_id = base_c.owner_id();
                for (j, &sub_c) in raw_cands.iter().enumerate() {
                    let sub_id = sub_c.owner_id();
                    if i == j || sub_id == base_id {
                        continue;
                    }
                    if sub_c.sym.modifiers.is_static
                        || sub_c.sym.modifiers.visibility == JavaVisibility::Private
                    {
                        continue;
                    }
                    if base_c.sym.modifiers.visibility == JavaVisibility::PackagePrivate
                        && (sub_c.package_name != base_c.package_name
                            || sub_c.root.module_root != base_c.root.module_root)
                    {
                        continue;
                    }
                    let sub_inherits_base = supers_by_owner
                        .get(&sub_id)
                        .is_some_and(|s| s.contains(&base_id));
                    let base_inherits_sub = supers_by_owner
                        .get(&base_id)
                        .is_some_and(|s| s.contains(&sub_id));
                    if sub_inherits_base
                        && !base_inherits_sub
                        && params_by_idx[j].as_ref() == Some(base_params)
                    {
                        shadowed = true;
                        break;
                    }
                }
            }
        }
        if !shadowed {
            out.push(base_c);
        }
    }
    out
}

fn prune_proven_static_hiding<'a>(
    model: &JavaWorkspaceModel,
    chain: &[TypeIdentity],
    raw_cands: Vec<&'a CallableEntry>,
    deps: &mut JavaDependencyKeys<'_>,
    waiters: &mut JavaDependencyKeys<'_>,
) -> Vec<&'a CallableEntry> {
    if raw_cands.len() <= 1 {
        return raw_cands;
    }
    let pos_by_owner: BTreeMap<&TypeIdentity, usize> =
        chain.iter().enumerate().map(|(i, id)| (id, i)).collect();
    let params_by_idx: Vec<Option<JavaConcreteParams>> = raw_cands
        .iter()
        .map(|c| resolve_callable_concrete_params(model, c, deps, waiters))
        .collect();

    let mut out = Vec::with_capacity(raw_cands.len());
    for (i, &base_c) in raw_cands.iter().enumerate() {
        let mut hidden = false;
        if let Some(base_params) = &params_by_idx[i] {
            if base_c.sym.modifiers.is_static
                && base_c.sym.modifiers.visibility != JavaVisibility::Private
            {
                let base_id = base_c.owner_id();
                let base_pos = pos_by_owner.get(&base_id).copied();
                for (j, &sub_c) in raw_cands.iter().enumerate() {
                    if i == j || !sub_c.sym.modifiers.is_static {
                        continue;
                    }
                    if sub_c.sym.modifiers.visibility == JavaVisibility::Private {
                        continue;
                    }
                    let sub_id = sub_c.owner_id();
                    if sub_id == base_id {
                        continue;
                    }
                    if base_c.sym.modifiers.visibility == JavaVisibility::PackagePrivate
                        && (sub_c.package_name != base_c.package_name
                            || sub_c.root.module_root != base_c.root.module_root)
                    {
                        continue;
                    }
                    let sub_pos = pos_by_owner.get(&sub_id).copied();
                    if let (Some(sp), Some(bp)) = (sub_pos, base_pos) {
                        if sp < bp && params_by_idx[j].as_ref() == Some(base_params) {
                            hidden = true;
                            break;
                        }
                    }
                }
            }
        }
        if !hidden {
            out.push(base_c);
        }
    }
    out
}

fn is_static_member_inherited_along_chain(
    model: &JavaWorkspaceModel,
    chain: &[TypeIdentity],
    owner_idx: usize,
    member: &CallableEntry,
) -> bool {
    if owner_idx == 0 {
        return true;
    }
    match member.sym.modifiers.visibility {
        JavaVisibility::Private => false,
        JavaVisibility::Public | JavaVisibility::Protected => true,
        JavaVisibility::PackagePrivate => chain[..owner_idx].iter().all(|sub_id| {
            model.files_by_path.get(&sub_id.file_path).is_some_and(|f| {
                f.ext.package_name == member.package_name
                    && f.root.module_root == member.root.module_root
            })
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_eligible_inherited_static_methods<'a>(
    model: &'a JavaWorkspaceModel,
    chain: &[TypeIdentity],
    method_name: &str,
    parsed: &JavaParsedFile,
    owner_top: &str,
    enclosing_supers: &[(TypeIdentity, BTreeSet<TypeIdentity>)],
    access_ctx: MemberAccessContext<'_>,
    deps: &mut JavaDependencyKeys<'_>,
    waiters: &mut JavaDependencyKeys<'_>,
) -> Vec<&'a CallableEntry> {
    let mut raw = Vec::new();
    for (idx, st) in chain.iter().enumerate() {
        if let Some(list) = model
            .callables_by_owner
            .get(&(st.clone(), method_name.to_string()))
        {
            for c in list {
                if c.sym.kind == "method"
                    && c.sym.modifiers.is_static
                    && is_static_member_inherited_along_chain(model, chain, idx, c)
                {
                    deps.record(&[&c.file_path]);
                    raw.push(c);
                }
            }
        }
    }
    prune_proven_static_hiding(model, chain, raw, deps, waiters)
        .into_iter()
        .filter(|c| {
            check_member_accessibility(
                parsed,
                owner_top,
                enclosing_supers,
                access_ctx,
                c.sym.modifiers.visibility,
                c.sym.modifiers.is_static,
                &c.top_level_owner,
                &c.owner_id(),
                c.package_name.as_deref(),
                &c.root,
            )
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn select_unique_callable_target<'a>(
    cands: &[&'a CallableEntry],
    args: &[JavaArgExpr],
    model: &JavaWorkspaceModel,
    caller_file: &JavaParsedFile,
    caller_enclosing_qnames: &[String],
    caller_type_params: &BTreeSet<String>,
    local_types: &JavaBodyLocals<'_>,
    deps: &mut JavaDependencyKeys<'_>,
    waiters: &mut JavaDependencyKeys<'_>,
) -> Result<(Option<&'a CallableEntry>, Confidence), UnresolvedRefReason> {
    let mut fixed_exact: Vec<&'a CallableEntry> = Vec::new();
    let mut fixed_sub: Vec<&'a CallableEntry> = Vec::new();
    let mut fixed_pot: Vec<&'a CallableEntry> = Vec::new();
    for &c in cands {
        let Some(meta) = &c.sym.callable else {
            continue;
        };
        // J-C01: Include variable-arity declarations in fixed-invocation phase using equivalent array type!
        match evaluate_fixed_applicability(
            args,
            c,
            &meta.params,
            model,
            caller_file,
            caller_enclosing_qnames,
            caller_type_params,
            local_types,
            deps,
            waiters,
        ) {
            ArgApp::ProvenExact => fixed_exact.push(c),
            ArgApp::ProvenSubtype => fixed_sub.push(c),
            ArgApp::Potentially => fixed_pot.push(c),
            ArgApp::Inapplicable => {}
        }
    }

    let fixed_proven_count = fixed_exact.len() + fixed_sub.len();
    let fixed_total = fixed_proven_count + fixed_pot.len();

    // J-B-R02: Uncertain/PotentiallyApplicable candidates NEVER allow resolution or fallthrough!
    if !fixed_pot.is_empty() {
        if fixed_total > 1 {
            return Err(UnresolvedRefReason::AmbiguousTarget {
                candidates: fixed_exact
                    .into_iter()
                    .chain(fixed_sub)
                    .chain(fixed_pot)
                    .map(|c| c.sym.key.to_canonical_string())
                    .collect(),
            });
        }
        return Err(UnresolvedRefReason::DynamicCallee);
    }

    if fixed_proven_count == 1 {
        return if let Some(&winner) = fixed_exact.first() {
            Ok((Some(winner), Confidence::Extracted))
        } else {
            Ok((Some(fixed_sub[0]), Confidence::Inferred))
        };
    }

    if fixed_proven_count > 1 {
        let all_proven: Vec<(&'a CallableEntry, Confidence)> = fixed_exact
            .iter()
            .map(|&c| (c, Confidence::Extracted))
            .chain(fixed_sub.iter().map(|&c| (c, Confidence::Inferred)))
            .collect();
        let mut most_specific: Option<(&'a CallableEntry, Confidence)> = None;
        for &(cand, conf) in &all_proven {
            let strictly_beats_all = all_proven.iter().all(|&(other, _)| {
                std::ptr::eq(cand, other)
                    || (is_cand_at_least_as_specific(model, cand, other, deps, waiters)
                        && !is_cand_at_least_as_specific(model, other, cand, deps, waiters))
            });
            if strictly_beats_all {
                if most_specific.is_some() {
                    most_specific = None;
                    break;
                }
                most_specific = Some((cand, conf));
            }
        }
        if let Some((winner, conf)) = most_specific {
            return Ok((Some(winner), conf));
        }
        return Err(UnresolvedRefReason::AmbiguousTarget {
            candidates: all_proven
                .into_iter()
                .map(|(c, _)| c.sym.key.to_canonical_string())
                .collect(),
        });
    }

    // Expanded varargs phase: ONLY reached when ALL fixed-invocation candidates are Inapplicable!
    let mut var_exact: Vec<&'a CallableEntry> = Vec::new();
    let mut var_sub: Vec<&'a CallableEntry> = Vec::new();
    let mut var_pot: Vec<&'a CallableEntry> = Vec::new();
    for &c in cands {
        let Some(meta) = &c.sym.callable else {
            continue;
        };
        if !meta.is_varargs {
            continue;
        }
        match evaluate_expanded_varargs_applicability(
            args,
            c,
            &meta.params,
            model,
            caller_file,
            caller_enclosing_qnames,
            caller_type_params,
            local_types,
            deps,
            waiters,
        ) {
            ArgApp::ProvenExact => var_exact.push(c),
            ArgApp::ProvenSubtype => var_sub.push(c),
            ArgApp::Potentially => var_pot.push(c),
            ArgApp::Inapplicable => {}
        }
    }
    let var_proven_count = var_exact.len() + var_sub.len();
    let var_total = var_proven_count + var_pot.len();
    if !var_pot.is_empty() {
        if var_total > 1 {
            return Err(UnresolvedRefReason::AmbiguousTarget {
                candidates: var_exact
                    .into_iter()
                    .chain(var_sub)
                    .chain(var_pot)
                    .map(|c| c.sym.key.to_canonical_string())
                    .collect(),
            });
        }
        return Err(UnresolvedRefReason::DynamicCallee);
    }
    if var_proven_count == 1 {
        return if let Some(&winner) = var_exact.first() {
            Ok((Some(winner), Confidence::Extracted))
        } else {
            Ok((Some(var_sub[0]), Confidence::Inferred))
        };
    }
    if var_proven_count > 1 {
        return Err(UnresolvedRefReason::AmbiguousTarget {
            candidates: var_exact
                .into_iter()
                .chain(var_sub)
                .map(|c| c.sym.key.to_canonical_string())
                .collect(),
        });
    }

    Ok((None, Confidence::Inferred))
}

fn is_package_provider(kind: &str) -> bool {
    matches!(kind, "class" | "interface" | "enum" | "record" | "annotation")
}

fn java_declaration_metadata(model: &JavaWorkspaceModel, parsed: &JavaParsedFile) -> (String, String, String) {
    let pkg_name = parsed.ext.package_name.as_deref().unwrap_or("");
    let module_node_key = format!("{}::<module>#module", parsed.rel_path);
    let mod_display = if parsed.ext.is_module_info {
        parsed
            .ext
            .jpms_module
            .as_ref()
            .map(|m| m.module_name.clone())
            .unwrap_or_else(|| "module-info".to_string())
    } else if !pkg_name.is_empty() {
        pkg_name.to_string()
    } else {
        parsed.rel_path.clone()
    };

    // Effective resolution_fp incorporates root identity and effective JPMS state (J-B-R01)
    let mut eff_res_h = blake3::Hasher::new();
    eff_res_h.update(parsed.ext.resolution_fp.as_bytes());
    eff_res_h.update(b"\x00");
    eff_res_h.update(parsed.root.root_id.as_bytes());
    eff_res_h.update(b"\x00");
    eff_res_h.update(parsed.root.module_root.as_bytes());
    eff_res_h.update(&[match parsed.root.kind {
        JavaSourceRootKind::Main => 0,
        JavaSourceRootKind::Test => 1,
    }]);
    eff_res_h.update(model.effective_jpms_sig_for_root(&parsed.root.root_id).as_bytes());
    let eff_resolution_fp = hex::encode(&eff_res_h.finalize().as_bytes()[..16]);
    (module_node_key, mod_display, eff_resolution_fp)
}

fn java_node_fields<'a>(
    parsed: &'a JavaParsedFile,
    canonical_key: &'a str,
    module_name: &'a str,
    resolution_fp: &'a str,
    symbol: Option<&'a crate::java_lang::JavaSymbol>,
    fingerprint: Option<&'a str>,
) -> crate::compact_ir::CompactNodeFields<'a> {
    use crate::compact_ir::CompactNodeFields;
    if let Some(symbol) = symbol {
        CompactNodeFields {
            canonical_key, module_name, resolution_fp,
            container: symbol.container.as_deref(),
            name: &symbol.name,
            qualified_name: &symbol.qualified_name,
            kind: &symbol.kind,
            start_line: symbol.start_line,
            end_line: symbol.end_line,
            identity_kind: NodeIdentityKind::Symbol,
            identity_stability: symbol.identity_stability,
            has_parse_error: symbol.has_parse_error,
            ast_v2_fp: fingerprint,
            docstring: symbol.docstring.as_deref(),
        }
    } else {
        CompactNodeFields {
            canonical_key, module_name, resolution_fp,
            container: None,
            name: "<module>",
            qualified_name: module_name,
            kind: "module",
            start_line: 1,
            end_line: parsed.ext.symbols.iter().map(|symbol| symbol.end_line).max().unwrap_or(1).max(1),
            identity_kind: NodeIdentityKind::Module,
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: parsed.ext.parse_status != JavaParseStatus::Ok,
            ast_v2_fp: None,
            docstring: None,
        }
    }
}

fn java_declaration_rows<'a>(
    parsed: &'a JavaParsedFile, module_node_key: &'a str, mod_display: &'a str, eff_resolution_fp: &'a str,
) -> impl Iterator<Item = JavaIrNodeDto> + 'a {
    std::iter::once(None)
        .chain(parsed.ext.symbols.iter().map(Some))
        .map(|symbol| {
            let symbol_key = symbol.map(|symbol| symbol.key.to_canonical_string());
            let key = symbol_key.as_deref().unwrap_or(module_node_key);
            let fingerprint = symbol.and_then(|symbol| symbol.fingerprint.as_ref())
                .map(|value| value.as_storage_string());
            let node = java_node_fields(parsed, key, mod_display, eff_resolution_fp, symbol, fingerprint.as_deref());
            JavaIrNodeDto {
                canonical_key: node.canonical_key.to_owned(),
                file_path: parsed.rel_path.clone(),
                module_name: node.module_name.to_owned(),
                container: node.container.map(str::to_owned),
                name: node.name.to_owned(),
                qualified_name: node.qualified_name.to_owned(),
                kind: node.kind.to_owned(),
                start_line: node.start_line,
                end_line: node.end_line,
                is_mod: node.identity_kind == NodeIdentityKind::Module,
                is_ord: node.identity_stability == IrIdentityStability::SnapshotOrdinalOnly,
                has_parse_error: node.has_parse_error,
                resolution_fp: node.resolution_fp.to_owned(),
                docstring: node.docstring.map(str::to_owned),
                ast_v2_fp: fingerprint,
            }
        })
}

fn resolve_java_file(model: &JavaWorkspaceModel, parsed: &JavaParsedFile) -> JavaResolvedFile {
    let resolved = resolve_java_file_with_groups::<BTreeSet<_>, BTreeSet<_>>(model, parsed, false, true, None)
        .expect("unmetered Java resolution");
    JavaResolvedFile {
        summary: resolved.summary,
        nodes: resolved.nodes.into_iter().map(|(key, row)| (key, std::sync::Arc::new(row))).collect(),
        edges: resolved.edges.into_iter().map(std::sync::Arc::new).collect(),
        unresolved: resolved.unresolved.into_iter().map(std::sync::Arc::new).collect(),
        forward_file_deps: resolved.forward_file_deps.into_unmetered_keys(),
        unresolved_waiters: resolved.unresolved_waiters.into_unmetered_keys(),
    }
}

fn emit_java_resolution<T: Ord + ResolvedRow + 'static>(
    failure: &JavaDependencyFailure, admission: &mut Option<&mut ResolverOutputAdmission>,
    rows: &mut impl ResolverRows<T>, row: T,
) -> Result<(), crate::resource::ResourceBudgetError> {
    if let Some(error) = failure.take() {
        return Err(error);
    }
    ResolverOutputAdmission::insert(admission, rows, row)
}

fn resolve_java_file_with_groups<E, U>(
    model: &JavaWorkspaceModel,
    parsed: &JavaParsedFile,
    grouped: bool,
    emit_declarations: bool,
    admission: Option<&mut ResolverOutputAdmission>,
) -> Result<JavaFileResolution<E, U>, crate::resource::ResourceBudgetError>
where
    E: ResolverRows<PartitionEdge>,
    U: ResolverRows<UnresolvedReference>,
{
    let failure = JavaDependencyFailure::default();
    let result = resolve_java_file_with_dependencies(model, parsed, grouped, emit_declarations, admission, &failure);
    match failure.into_inner() {
        Some(error) => Err(error),
        None => result,
    }
}

fn resolve_java_file_with_dependencies<E, U>(
    model: &JavaWorkspaceModel,
    parsed: &JavaParsedFile,
    grouped: bool,
    emit_declarations: bool,
    mut admission: Option<&mut ResolverOutputAdmission>,
    failure: &JavaDependencyFailure,
) -> Result<JavaFileResolution<E, U>, crate::resource::ResourceBudgetError>
where
    E: ResolverRows<PartitionEdge>,
    U: ResolverRows<UnresolvedReference>,
{
    // Per-file canonical-key index: preserves first-match semantics for duplicate keys.
    let mut sym_index_by_ck: std::collections::HashMap<String, usize> =
        std::collections::HashMap::with_capacity(parsed.ext.symbols.len());
    for (i, sym) in parsed.ext.symbols.iter().enumerate() {
        sym_index_by_ck
            .entry(sym.key.to_canonical_string())
            .or_insert(i);
    }
    let mut edges = E::empty(admission.as_deref(), "resolver-edges")?;
    let mut unresolved = U::empty(admission.as_deref(), "resolver-unresolved")?;
    let governor = admission.as_deref().map(ResolverOutputAdmission::governor);
    let mut deps = JavaDependencyKeys::new(governor, "resolver-dependency-files", failure);
    let mut waiters = JavaDependencyKeys::new(governor, "resolver-dependency-waiters", failure);

    let pkg_name = parsed.ext.package_name.as_deref().unwrap_or("");
    let (module_node_key, mod_display, eff_resolution_fp) = java_declaration_metadata(model, parsed);
    let nodes = if emit_declarations {
        java_declaration_rows(parsed, &module_node_key, &mod_display, &eff_resolution_fp)
            .map(|node| (node.canonical_key.clone(), node)).collect()
    } else {
        BTreeMap::new()
    };

    // Same-package peers & root module-info are dependencies for conservative invalidation
    if let Some(pkg_peers) = model.types_by_pkg.get(pkg_name).filter(|_| !grouped) {
        for peer in pkg_peers {
            if peer.file_path != parsed.rel_path && peer.root.module_root == parsed.root.module_root
            {
                deps.record(&[&peer.file_path]);
            }
        }
    }
    if let Some(mod_name) = model.jpms_by_root_id.get(&parsed.root.root_id) {
        if let Some(jm) = model.jpms_by_module_name.get(mod_name) {
            if jm.module_file != parsed.rel_path {
                deps.record(&[&jm.module_file]);
            }
        }
    }

    // JPMS requires -> ImportsFrom between module-info.java files
    if let Some(jm) = &parsed.ext.jpms_module {
        for req in &jm.requires {
            waiters.record(&["jpms:", &req.module_name]);
            if let Some(target_jm) = model.jpms_by_module_name.get(&req.module_name) {
                let dst_mod_key = format!("{}::<module>#module", target_jm.module_file);
                deps.record(&[&target_jm.module_file]);
                emit_java_resolution(failure, &mut admission, &mut edges, PartitionEdge::new(
                    module_node_key.clone(),
                    dst_mod_key,
                    RelationKind::ImportsFrom,
                    EdgeProvenanceKind::ExplicitImportModule,
                    parsed.rel_path.clone(),
                    req.line,
                    vec![format!("requires {}", req.module_name)],
                ))?;
            } else if !req.module_name.starts_with("java.")
                && !req.module_name.starts_with("jdk.")
            {
                emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                    file: parsed.rel_path.clone(),
                    enclosing_symbol: Some(module_node_key.clone()),
                    line: req.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: req.module_name.clone(),
                    reason: UnresolvedRefReason::ExternalOrMissingModule,
                })?;
            }
        }
    }

    // Imports resolution
    for imp in &parsed.ext.imports {
        if imp.is_wildcard {
            if imp.is_static {
                waiters.record(&["swild:", &imp.raw_path]);
                if let Some(cands) = model.types_by_fqn.get(&imp.raw_path) {
                    let visible: Vec<&TypeEntry> = cands
                        .iter()
                        .filter(|t| model.check_type_visibility(&parsed.root, t, &mut deps).is_ok())
                        .collect();
                    if visible.len() == 1 {
                        let t = visible[0];
                        deps.record(&[&t.file_path]);
                        if t.stability == IrIdentityStability::DurableCanonical {
                            emit_java_resolution(failure, &mut admission, &mut edges, PartitionEdge::new(
                                module_node_key.clone(),
                                t.node_key.clone(),
                                RelationKind::ImportsFrom,
                                EdgeProvenanceKind::WildcardImportResolution,
                                parsed.rel_path.clone(),
                                imp.line,
                                vec![format!("import static {}.*", imp.raw_path)],
                            ))?;
                        }
                    }
                }
            } else {
                waiters.record(&["wild:", &imp.raw_path]);
                if let Some(pkg_types) = model.types_by_pkg.get(&imp.raw_path) {
                    let mut linked_files = BTreeSet::new();
                    for t in pkg_types {
                        if model.check_type_visibility(&parsed.root, t, &mut deps).is_ok()
                            && linked_files.insert(t.file_path.clone())
                        {
                            deps.record(&[&t.file_path]);
                            emit_java_resolution(failure, &mut admission, &mut edges, PartitionEdge::new(
                                module_node_key.clone(),
                                format!("{}::<module>#module", t.file_path),
                                RelationKind::ImportsFrom,
                                EdgeProvenanceKind::WildcardImportResolution,
                                parsed.rel_path.clone(),
                                imp.line,
                                vec![format!("import {}.*", imp.raw_path)],
                            ))?;
                        }
                    }
                }
            }
        } else if !imp.is_static {
            waiters.record(&["fqn:", &imp.raw_path]);
            if let Some(cands) = model.types_by_fqn.get(&imp.raw_path) {
                let mut visible = Vec::new();
                let mut blocked = None;
                for t in cands {
                    match model.check_type_visibility(&parsed.root, t, &mut deps) {
                        Ok(()) => visible.push(t),
                        Err(r) => blocked = Some(r),
                    }
                }
                if visible.len() == 1 {
                    let t = visible[0];
                    deps.record(&[&t.file_path]);
                    if t.stability == IrIdentityStability::DurableCanonical {
                        emit_java_resolution(failure, &mut admission, &mut edges, PartitionEdge::new(
                            module_node_key.clone(),
                            t.node_key.clone(),
                            RelationKind::ImportsFrom,
                            EdgeProvenanceKind::ExplicitFromImportSymbol,
                            parsed.rel_path.clone(),
                            imp.line,
                            vec![format!("import {}", imp.raw_path)],
                        ))?;
                    }
                } else if visible.len() > 1 {
                    emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                        file: parsed.rel_path.clone(),
                        enclosing_symbol: Some(module_node_key.clone()),
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: imp.raw_path.clone(),
                        reason: UnresolvedRefReason::AmbiguousTarget {
                            candidates: visible.into_iter().map(|t| t.node_key.clone()).collect(),
                        },
                    })?;
                } else if let Some(r) = blocked {
                    emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                        file: parsed.rel_path.clone(),
                        enclosing_symbol: Some(module_node_key.clone()),
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: imp.raw_path.clone(),
                        reason: r,
                    })?;
                }
            } else if !imp.raw_path.starts_with("java.") && !imp.raw_path.starts_with("javax.") {
                emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                    file: parsed.rel_path.clone(),
                    enclosing_symbol: Some(module_node_key.clone()),
                    line: imp.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: imp.raw_path.clone(),
                    reason: UnresolvedRefReason::ExternalOrMissingModule,
                })?;
            }
        }
    }

    // Heritage resolution -> Inherits edges
    for h in &parsed.ext.heritage {
        if h.kind == JavaHeritageKind::Permits {
            continue;
        }
        let owner_fqn = fqn_for_type(parsed.ext.package_name.as_deref(), &h.owner_qualified_name);
        let owner_node_key = model
            .types_by_fqn
            .get(&owner_fqn)
            .and_then(|v| v.iter().find(|t| t.file_path == parsed.rel_path))
            .map(|t| t.node_key.clone());
        let Some(src_key) = owner_node_key else {
            continue;
        };
        let raw_t = h.target_type.split('<').next().unwrap_or(&h.target_type).trim();
        let enc = enclosing_qname_prefixes(&h.owner_qualified_name);
        match resolve_type_name(model, parsed, &enc, raw_t, &mut deps, &mut waiters) {
            TypeLookupOutcome::Resolved(te) => {
                if te.stability == IrIdentityStability::SnapshotOrdinalOnly {
                    emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                        file: parsed.rel_path.clone(),
                        enclosing_symbol: Some(src_key),
                        line: h.line,
                        kind: UnresolvedRefKind::Inheritance,
                        raw_target: raw_t.to_string(),
                        reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                            candidates: vec![te.node_key],
                        },
                    })?;
                } else {
                    let prov = match h.kind {
                        JavaHeritageKind::ImplementsInterface => {
                            EdgeProvenanceKind::ImplementsInterface
                        }
                        JavaHeritageKind::ExtendsInterface => {
                            EdgeProvenanceKind::InterfaceExtends
                        }
                        JavaHeritageKind::ExtendsClass | JavaHeritageKind::Permits => {
                            EdgeProvenanceKind::ExplicitClassBase
                        }
                    };
                    emit_java_resolution(failure, &mut admission, &mut edges, PartitionEdge::new(
                        src_key,
                        te.node_key,
                        RelationKind::Inherits,
                        prov,
                        parsed.rel_path.clone(),
                        h.line,
                        vec![h.target_type.clone()],
                    ))?;
                }
            }
            TypeLookupOutcome::ExternalCoreJavaLang(_) => {}
            TypeLookupOutcome::Unresolved(reason) => {
                emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                    file: parsed.rel_path.clone(),
                    enclosing_symbol: Some(src_key),
                    line: h.line,
                    kind: UnresolvedRefKind::Inheritance,
                    raw_target: raw_t.to_string(),
                    reason,
                })?;
            }
        }
    }

    // Type references on declarations -> References edges
    for tr in &parsed.ext.type_refs {
        let Some(src_key) = tr.enclosing_symbol.clone() else {
            continue;
        };
        let decl_sym = sym_index_by_ck
            .get(src_key.as_str())
            .map(|&i| &parsed.ext.symbols[i]);
        let enc = decl_sym
            .and_then(|s| s.container.clone().or_else(|| Some(s.qualified_name.clone())))
            .map(|q| enclosing_qname_prefixes(&q))
            .unwrap_or_default();
        // Skip type parameters in enclosing symbol/type (respecting JLS static boundaries)
        let visible_tps = collect_type_params_for_enclosing(parsed, &enc, decl_sym);
        let base_type = tr
            .type_expr
            .trim()
            .split('<')
            .next()
            .unwrap_or(&tr.type_expr)
            .split('[')
            .next()
            .unwrap_or(&tr.type_expr)
            .trim();
        if visible_tps.contains(base_type) {
            continue;
        }
        match resolve_type_name(model, parsed, &enc, &tr.type_expr, &mut deps, &mut waiters) {
            TypeLookupOutcome::Resolved(te) => {
                if te.stability == IrIdentityStability::DurableCanonical {
                    let prov = if tr.is_annotation {
                        EdgeProvenanceKind::DecoratorReference
                    } else {
                        EdgeProvenanceKind::TypeAnnotationReference
                    };
                    emit_java_resolution(failure, &mut admission, &mut edges, PartitionEdge::new(
                        src_key,
                        te.node_key,
                        RelationKind::References,
                        prov,
                        parsed.rel_path.clone(),
                        tr.line,
                        vec![tr.type_expr.clone()],
                    ))?;
                }
            }
            TypeLookupOutcome::ExternalCoreJavaLang(_) => {}
            TypeLookupOutcome::Unresolved(reason) => {
                emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                    file: parsed.rel_path.clone(),
                    enclosing_symbol: Some(src_key),
                    line: tr.line,
                    kind: UnresolvedRefKind::Reference,
                    raw_target: tr.type_expr.clone(),
                    reason,
                })?;
            }
        }
    }

    // Body events resolution (calls, constructors, method references, field refs, local type refs)
    let mut context_admission: Option<crate::resource::AdmissionGuard> = None;
    let mut enclosing_contexts = std::collections::HashMap::new();
    for be in &parsed.ext.body_events {
        let src_key = be.enclosing_key.clone();
        let owner_top = top_level_of_qname(&be.owner_type_qname);
        if !enclosing_contexts.contains_key(&be.owner_type_qname) {
            // The compact path reuses only the current owner's context. Keep
            // the compatibility resolver's existing memo unchanged.
            if grouped {
                enclosing_contexts.clear();
                context_admission = None;
            }
            let enc_type_qnames = enclosing_qname_prefixes(&be.owner_type_qname);
            let mut enclosing_supers: Vec<(TypeIdentity, BTreeSet<TypeIdentity>)> = Vec::new();
            for enc_qn in &enc_type_qnames {
                let enc_fqn = fqn_for_type(parsed.ext.package_name.as_deref(), enc_qn);
                let enc_id = TypeIdentity {
                    file_path: parsed.rel_path.clone(),
                    fqn: enc_fqn,
                };
                let (supers, _) =
                    collect_type_supertypes_bfs(model, &enc_id, &mut deps, &mut waiters);
                if let Some(admission) = &mut admission {
                    const RESOURCE: &str = "java-enclosing-context";
                    let bytes = std::iter::once(&enc_id).chain(&supers).try_fold(
                        enc_qn.capacity(), |bytes, identity| {
                            let bytes = crate::partition_driver::add_work(bytes, identity.fqn.capacity(), RESOURCE)?;
                            crate::partition_driver::add_work(bytes, identity.file_path.capacity(), RESOURCE)
                        },
                    )?;
                    let reserved = admission.admit_context(&[
                        (supers.len(), std::mem::size_of::<TypeIdentity>() + 48),
                        (2, std::mem::size_of::<TypeIdentity>() + std::mem::size_of::<String>() + 48),
                        (1, bytes),
                    ])?;
                    if let Some(context_admission) = &mut context_admission {
                        context_admission.absorb(reserved);
                    } else {
                        context_admission = Some(reserved);
                    }
                }
                enclosing_supers.push((enc_id, supers.into_iter().collect()));
            }
            enclosing_contexts.insert(be.owner_type_qname.clone(), (enc_type_qnames, enclosing_supers));
        }
        let (enc_type_qnames, enclosing_supers) = &enclosing_contexts[&be.owner_type_qname];
        let caller_sym = sym_index_by_ck
            .get(src_key.as_str())
            .map(|&i| &parsed.ext.symbols[i]);
        let caller_tps =
            collect_type_params_for_enclosing(parsed, &enc_type_qnames, caller_sym);

        let mut locals = JavaBodyLocals::new(
            &be.events, admission.as_deref().map(ResolverOutputAdmission::governor),
        )?;
        for ev in &be.events {
            match ev {
                JavaBodyEvent::ScopeEnter => locals.enter(),
                JavaBodyEvent::ScopeExit => locals.exit(),
                JavaBodyEvent::LocalBind { name, type_expr } => locals.bind(name, type_expr),
                JavaBodyEvent::TypeRef { type_expr, line } => {
                    let base_type = type_expr
                        .trim()
                        .split('<')
                        .next()
                        .unwrap_or(type_expr)
                        .split('[')
                        .next()
                        .unwrap_or(type_expr)
                        .trim();
                    if caller_tps.contains(base_type) {
                        continue;
                    }
                    match resolve_type_name(
                        model,
                        parsed,
                        &enc_type_qnames,
                        type_expr,
                        &mut deps,
                        &mut waiters,
                    ) {
                        TypeLookupOutcome::Resolved(te) => {
                            if te.stability == IrIdentityStability::DurableCanonical {
                                emit_java_resolution(failure, &mut admission, &mut edges, PartitionEdge::new(
                                    src_key.clone(),
                                    te.node_key,
                                    RelationKind::References,
                                    EdgeProvenanceKind::TypeAnnotationReference,
                                    parsed.rel_path.clone(),
                                    *line,
                                    vec![type_expr.clone()],
                                ))?;
                            }
                        }
                        TypeLookupOutcome::ExternalCoreJavaLang(_) => {}
                        TypeLookupOutcome::Unresolved(reason) => {
                            emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                                file: parsed.rel_path.clone(),
                                enclosing_symbol: Some(src_key.clone()),
                                line: *line,
                                kind: UnresolvedRefKind::Reference,
                                raw_target: type_expr.clone(),
                                reason,
                            })?;
                        }
                    }
                }
                JavaBodyEvent::ConstructorCall {
                    target_type,
                    is_anonymous: _,
                    args,
                    line,
                } => {
                    match resolve_type_name(
                        model,
                        parsed,
                        &enc_type_qnames,
                        target_type,
                        &mut deps,
                        &mut waiters,
                    ) {
                        TypeLookupOutcome::Resolved(te) => {
                            let simple = target_type.rsplit('.').next().unwrap_or(target_type);
                            let declared_ctors: Vec<&CallableEntry> = model
                                .callables_by_owner
                                .get(&(te.id(), simple.to_string()))
                                .map(|v| v.iter().filter(|c| c.sym.kind == "constructor").collect())
                                .unwrap_or_default();
                            if declared_ctors.is_empty() {
                                // D2: No synthetic implicit constructor nodes and no Calls edges targeting type nodes!
                                if te.stability == IrIdentityStability::DurableCanonical {
                                    emit_java_resolution(failure, &mut admission, &mut edges, PartitionEdge::new(
                                        src_key.clone(),
                                        te.node_key,
                                        RelationKind::References,
                                        EdgeProvenanceKind::TypeAnnotationReference,
                                        parsed.rel_path.clone(),
                                        *line,
                                        vec![format!("new {target_type}() [implicit]")],
                                    ))?;
                                }
                            } else {
                                let ctors: Vec<&CallableEntry> = declared_ctors
                                    .into_iter()
                                    .filter(|c| {
                                        check_member_accessibility(
                                            parsed,
                                            owner_top,
                                            &enclosing_supers,
                                            MemberAccessContext::Constructor,
                                            c.sym.modifiers.visibility,
                                            c.sym.modifiers.is_static,
                                            &c.top_level_owner,
                                            &c.owner_id(),
                                            c.package_name.as_deref(),
                                            &c.root,
                                        )
                                    })
                                    .collect();
                                if ctors.is_empty() {
                                    emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                                        file: parsed.rel_path.clone(),
                                        enclosing_symbol: Some(src_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: format!("new {target_type}"),
                                        reason: UnresolvedRefReason::SymbolNotFoundInModule,
                                    })?;
                                } else {
                                    match select_unique_callable_target(
                                        &ctors,
                                        args,
                                        model,
                                        parsed,
                                        &enc_type_qnames,
                                        &caller_tps,
                                        &locals,
                                        &mut deps,
                                        &mut waiters,
                                    ) {
                                        Ok((Some(winner), conf)) => {
                                            if winner.sym.identity_stability
                                                == IrIdentityStability::SnapshotOrdinalOnly
                                            {
                                                emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                                                    file: parsed.rel_path.clone(),
                                                    enclosing_symbol: Some(src_key.clone()),
                                                    line: *line,
                                                    kind: UnresolvedRefKind::Call,
                                                    raw_target: format!("new {target_type}"),
                                                    reason:
                                                        UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                                                            candidates: vec![winner
                                                                .sym
                                                                .key
                                                                .to_canonical_string()],
                                                        },
                                                })?;
                                            } else {
                                                let prov = if conf == Confidence::Extracted {
                                                    EdgeProvenanceKind::LexicalDirectCall
                                                } else {
                                                    EdgeProvenanceKind::ConstructorBindingMethodDispatch
                                                };
                                                emit_java_resolution(failure, &mut admission, &mut edges, PartitionEdge::new(
                                                    src_key.clone(),
                                                    winner.sym.key.to_canonical_string(),
                                                    RelationKind::Calls,
                                                    prov,
                                                    parsed.rel_path.clone(),
                                                    *line,
                                                    vec![format!("new {target_type}")],
                                                ))?;
                                            }
                                        }
                                        Ok((None, _)) => {
                                            emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                                                file: parsed.rel_path.clone(),
                                                enclosing_symbol: Some(src_key.clone()),
                                                line: *line,
                                                kind: UnresolvedRefKind::Call,
                                                raw_target: format!("new {target_type}"),
                                                reason: UnresolvedRefReason::SymbolNotFoundInModule,
                                            })?;
                                        }
                                        Err(reason) => {
                                            emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                                                file: parsed.rel_path.clone(),
                                                enclosing_symbol: Some(src_key.clone()),
                                                line: *line,
                                                kind: UnresolvedRefKind::Call,
                                                raw_target: format!("new {target_type}"),
                                                reason,
                                            })?;
                                        }
                                    }
                                }
                            }
                        }
                        TypeLookupOutcome::ExternalCoreJavaLang(_) => {}
                        TypeLookupOutcome::Unresolved(reason) => {
                            emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                                file: parsed.rel_path.clone(),
                                enclosing_symbol: Some(src_key.clone()),
                                line: *line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: format!("new {target_type}"),
                                reason,
                            })?;
                        }
                    }
                }
                JavaBodyEvent::MethodRef {
                    target,
                    method_name,
                    line,
                } => {
                    // Method references NEVER emit Calls; emit References only when uniquely bound & discovery_complete.
                    let is_this_ref = target == "this";
                    let target_id_opt = if is_this_ref {
                        Some(TypeIdentity {
                            file_path: parsed.rel_path.clone(),
                            fqn: fqn_for_type(
                                parsed.ext.package_name.as_deref(),
                                &be.owner_type_qname,
                            ),
                        })
                    } else if let Some(lt) = locals.get(target) {
                        let raw_lt = lt.split('<').next().unwrap_or(lt).trim();
                        match resolve_type_name(
                            model,
                            parsed,
                            &enc_type_qnames,
                            raw_lt,
                            &mut deps,
                            &mut waiters,
                        ) {
                            TypeLookupOutcome::Resolved(te) => Some(te.id()),
                            _ => None,
                        }
                    } else {
                        match resolve_type_name(
                            model,
                            parsed,
                            &enc_type_qnames,
                            target,
                            &mut deps,
                            &mut waiters,
                        ) {
                            TypeLookupOutcome::Resolved(te) => Some(te.id()),
                            _ => None,
                        }
                    };
                    let Some(target_id) = target_id_opt else {
                        emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                            file: parsed.rel_path.clone(),
                            enclosing_symbol: Some(src_key.clone()),
                            line: *line,
                            kind: UnresolvedRefKind::Reference,
                            raw_target: format!("{target}::{method_name}"),
                            reason: UnresolvedRefReason::UnboundName,
                        })?;
                        continue;
                    };
                    let (supertypes, disc_ok) =
                        collect_type_supertypes_bfs(model, &target_id, &mut deps, &mut waiters);
                    if !disc_ok {
                        emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                            file: parsed.rel_path.clone(),
                            enclosing_symbol: Some(src_key.clone()),
                            line: *line,
                            kind: UnresolvedRefKind::Reference,
                            raw_target: format!("{target}::{method_name}"),
                            reason: UnresolvedRefReason::ExternalOrMissingModule,
                        })?;
                        continue;
                    }
                    let target_supers: BTreeSet<TypeIdentity> = supertypes.iter().cloned().collect();
                    let mut raw_cands = Vec::new();
                    for st in &supertypes {
                        if let Some(list) = model.callables_by_owner.get(&(st.clone(), method_name.clone())) {
                            for c in list {
                                let ctx = if is_this_ref {
                                    MemberAccessContext::SelfOrSuper { self_id: &target_id }
                                } else if c.sym.modifiers.is_static {
                                    MemberAccessContext::StaticMember
                                } else {
                                    MemberAccessContext::ExplicitInstance {
                                        receiver_supers: &target_supers,
                                    }
                                };
                                if c.sym.kind == "method"
                                    && check_member_accessibility(
                                        parsed,
                                        owner_top,
                                        &enclosing_supers,
                                        ctx,
                                        c.sym.modifiers.visibility,
                                        c.sym.modifiers.is_static,
                                        &c.top_level_owner,
                                        &c.owner_id(),
                                        c.package_name.as_deref(),
                                        &c.root,
                                    )
                                {
                                    deps.record(&[&c.file_path]);
                                    raw_cands.push(c);
                                }
                            }
                        }
                    }
                    let cands = prune_proven_overrides(model, raw_cands, &mut deps, &mut waiters);
                    if cands.len() == 1 && cands[0].sym.identity_stability == IrIdentityStability::DurableCanonical {
                        let prov = if cands[0].file_path == parsed.rel_path {
                            EdgeProvenanceKind::LexicalSymbolReference
                        } else {
                            EdgeProvenanceKind::ImportedSymbolReference
                        };
                        emit_java_resolution(failure, &mut admission, &mut edges, PartitionEdge::new(
                            src_key.clone(),
                            cands[0].sym.key.to_canonical_string(),
                            RelationKind::References,
                            prov,
                            parsed.rel_path.clone(),
                            *line,
                            vec![format!("{target}::{method_name}")],
                        ))?;
                    } else if cands.len() > 1 {
                        emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                            file: parsed.rel_path.clone(),
                            enclosing_symbol: Some(src_key.clone()),
                            line: *line,
                            kind: UnresolvedRefKind::Reference,
                            raw_target: format!("{target}::{method_name}"),
                            reason: UnresolvedRefReason::AmbiguousTarget {
                                candidates: cands
                                    .into_iter()
                                    .map(|c| c.sym.key.to_canonical_string())
                                    .collect(),
                            },
                        })?;
                    } else {
                        emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                            file: parsed.rel_path.clone(),
                            enclosing_symbol: Some(src_key.clone()),
                            line: *line,
                            kind: UnresolvedRefKind::Reference,
                            raw_target: format!("{target}::{method_name}"),
                            reason: UnresolvedRefReason::SymbolNotFoundInModule,
                        })?;
                    }
                }
                JavaBodyEvent::MethodCall {
                    receiver,
                    method_name,
                    args,
                    line,
                } => {
                    let mut cands: Vec<&CallableEntry> = Vec::new();
                    let mut discovery_complete = true;
                    let mut receiver_start_id: Option<TypeIdentity> = None;
                    let mut is_super_dispatch = false;
                    let mut static_cross_tier_ambiguous = false;

                    match receiver {
                        JavaCallReceiver::Implicit => {
                            // J-C04: Lexical method-name shadowing!
                            // Walk enclosing types innermost->outermost; STOP at first lexical group
                            // that declares (directly or via supertypes) any method named `method_name`.
                            let mut found_lexical_group = false;
                            for enc_qn in enc_type_qnames.iter().rev() {
                                let enc_fqn = fqn_for_type(parsed.ext.package_name.as_deref(), enc_qn);
                                let enc_id = TypeIdentity {
                                    file_path: parsed.rel_path.clone(),
                                    fqn: enc_fqn,
                                };
                                let (supers, disc_ok) = collect_type_supertypes_bfs(
                                    model,
                                    &enc_id,
                                    &mut deps,
                                    &mut waiters,
                                );
                                let (static_chain, static_disc_ok) =
                                    collect_static_class_hierarchy_bfs(
                                        model,
                                        &enc_id,
                                        &mut deps,
                                        &mut waiters,
                                    );
                                if !disc_ok || !static_disc_ok {
                                    discovery_complete = false;
                                }
                                let mut raw_inst_cands = Vec::new();
                                if !be.is_static {
                                    for st in &supers {
                                        if let Some(list) = model
                                            .callables_by_owner
                                            .get(&(st.clone(), method_name.clone()))
                                        {
                                            for c in list {
                                                if c.sym.kind == "method"
                                                    && !c.sym.modifiers.is_static
                                                    && check_member_accessibility(
                                                        parsed,
                                                        owner_top,
                                                        &enclosing_supers,
                                                        MemberAccessContext::SelfOrSuper {
                                                            self_id: &enc_id,
                                                        },
                                                        c.sym.modifiers.visibility,
                                                        c.sym.modifiers.is_static,
                                                        &c.top_level_owner,
                                                        &c.owner_id(),
                                                        c.package_name.as_deref(),
                                                        &c.root,
                                                    )
                                                {
                                                    deps.record(&[&c.file_path]);
                                                    raw_inst_cands.push(c);
                                                }
                                            }
                                        }
                                    }
                                }
                                let mut group_cands = prune_proven_overrides(
                                    model,
                                    raw_inst_cands,
                                    &mut deps,
                                    &mut waiters,
                                );
                                let stat_cands = collect_eligible_inherited_static_methods(
                                    model,
                                    &static_chain,
                                    method_name,
                                    parsed,
                                    owner_top,
                                    &enclosing_supers,
                                    MemberAccessContext::SelfOrSuper { self_id: &enc_id },
                                    &mut deps,
                                    &mut waiters,
                                );
                                group_cands.extend(stat_cands);
                                if !group_cands.is_empty() || !discovery_complete {
                                    cands = group_cands;
                                    receiver_start_id = Some(enc_id);
                                    found_lexical_group = true;
                                    break;
                                }
                            }
                            // Only if NO enclosing lexical group declared `method_name` AND discovery was complete,
                            // check static imports (J-C04 + J-B-R04 + R08): ALWAYS inspect both single-static and wildcard-static!
                            if !found_lexical_group && discovery_complete {
                                let mut single_static_cands: Vec<&CallableEntry> = Vec::new();
                                for imp in parsed
                                    .ext
                                    .imports
                                    .iter()
                                    .filter(|i| i.is_static && !i.is_wildcard)
                                {
                                    if let Some((owner_t, mname)) = imp.raw_path.rsplit_once('.') {
                                        if mname == method_name {
                                            if let Some(t_cands) = model.types_by_fqn.get(owner_t) {
                                                let visible: Vec<&TypeEntry> = t_cands
                                                    .iter()
                                                    .filter(|t| {
                                                        model
                                                            .check_type_visibility(
                                                                &parsed.root,
                                                                t,
                                                                &mut deps,
                                                            )
                                                            .is_ok()
                                                    })
                                                    .collect();
                                                if visible.len() == 1 {
                                                    let te = visible[0];
                                                    let (chain, disc_ok) =
                                                        collect_static_class_hierarchy_bfs(
                                                            model,
                                                            &te.id(),
                                                            &mut deps,
                                                            &mut waiters,
                                                        );
                                                    if !disc_ok {
                                                        discovery_complete = false;
                                                    } else {
                                                        single_static_cands.extend(
                                                            collect_eligible_inherited_static_methods(
                                                                model,
                                                                &chain,
                                                                mname,
                                                                parsed,
                                                                owner_top,
                                                                &enclosing_supers,
                                                                MemberAccessContext::StaticMember,
                                                                &mut deps,
                                                                &mut waiters,
                                                            ),
                                                        );
                                                    }
                                                } else {
                                                    discovery_complete = false;
                                                }
                                            } else {
                                                discovery_complete = false;
                                            }
                                        }
                                    }
                                }

                            let mut single_static_sigs: Vec<JavaConcreteParams> = Vec::new();
                                for &sc in &single_static_cands {
                                    if let Some(ps) = resolve_callable_concrete_params(
                                        model,
                                        sc,
                                        &mut deps,
                                        &mut waiters,
                                    ) {
                                        single_static_sigs.push(ps);
                                    }
                                }

                                let mut wildcard_static_cands: Vec<&CallableEntry> = Vec::new();
                                for imp in parsed
                                    .ext
                                    .imports
                                    .iter()
                                    .filter(|i| i.is_static && i.is_wildcard)
                                {
                                    waiters.record(&["swild:", &imp.raw_path]);
                                    if let Some(t_cands) = model.types_by_fqn.get(&imp.raw_path) {
                                        let visible: Vec<&TypeEntry> = t_cands
                                            .iter()
                                            .filter(|t| {
                                                model
                                                    .check_type_visibility(
                                                        &parsed.root,
                                                        t,
                                                        &mut deps,
                                                    )
                                                    .is_ok()
                                            })
                                            .collect();
                                        if visible.len() == 1 {
                                            let te = visible[0];
                                            let (chain, disc_ok) =
                                                collect_static_class_hierarchy_bfs(
                                                    model,
                                                    &te.id(),
                                                    &mut deps,
                                                    &mut waiters,
                                                );
                                            if !disc_ok {
                                                discovery_complete = false;
                                            } else {
                                                for c in collect_eligible_inherited_static_methods(
                                                    model,
                                                    &chain,
                                                    method_name,
                                                    parsed,
                                                    owner_top,
                                                    &enclosing_supers,
                                                    MemberAccessContext::StaticMember,
                                                    &mut deps,
                                                    &mut waiters,
                                                ) {
                                                    // Single-static shadows wildcard-static ONLY at identical concrete signature
                                                    let shadowed_by_single =
                                                        resolve_callable_concrete_params(
                                                            model,
                                                            c,
                                                            &mut deps,
                                                            &mut waiters,
                                                        )
                                                        .is_some_and(|ps| {
                                                            single_static_sigs.contains(&ps)
                                                        });
                                                    if !shadowed_by_single {
                                                        wildcard_static_cands.push(c);
                                                    }
                                                }
                                            }
                                        } else {
                                            discovery_complete = false;
                                        }
                                    } else {
                                        discovery_complete = false;
                                    }
                                }

                                if !single_static_cands.is_empty()
                                    && !wildcard_static_cands.is_empty()
                                {
                                    let mut tier_has_app = |tier: &[&CallableEntry]| -> bool {
                                        tier.iter().any(|c| {
                                            let Some(meta) = &c.sym.callable else {
                                                return false;
                                            };
                                            let fx = evaluate_fixed_applicability(
                                                args,
                                                c,
                                                &meta.params,
                                                model,
                                                parsed,
                                                &enc_type_qnames,
                                                &caller_tps,
                                                &locals,
                                                &mut deps,
                                                &mut waiters,
                                            );
                                            if fx != ArgApp::Inapplicable {
                                                return true;
                                            }
                                            meta.is_varargs
                                                && evaluate_expanded_varargs_applicability(
                                                    args,
                                                    c,
                                                    &meta.params,
                                                    model,
                                                    parsed,
                                                    &enc_type_qnames,
                                                    &caller_tps,
                                                    &locals,
                                                    &mut deps,
                                                    &mut waiters,
                                                ) != ArgApp::Inapplicable
                                        })
                                    };
                                    if tier_has_app(&single_static_cands)
                                        && tier_has_app(&wildcard_static_cands)
                                    {
                                        static_cross_tier_ambiguous = true;
                                    }
                                }
                                cands.extend(single_static_cands);
                                cands.extend(wildcard_static_cands);
                            }
                        }
                        JavaCallReceiver::This => {
                            let enc_fqn = fqn_for_type(
                                parsed.ext.package_name.as_deref(),
                                &be.owner_type_qname,
                            );
                            let enc_id = TypeIdentity {
                                file_path: parsed.rel_path.clone(),
                                fqn: enc_fqn,
                            };
                            receiver_start_id = Some(enc_id.clone());
                            let (supers, disc_ok) = collect_type_supertypes_bfs(
                                model,
                                &enc_id,
                                &mut deps,
                                &mut waiters,
                            );
                            let (static_chain, static_disc_ok) =
                                collect_static_class_hierarchy_bfs(
                                    model,
                                    &enc_id,
                                    &mut deps,
                                    &mut waiters,
                                );
                            discovery_complete = disc_ok && static_disc_ok;
                            let mut raw_inst_cands = Vec::new();
                            for st in &supers {
                                if let Some(list) =
                                    model.callables_by_owner.get(&(st.clone(), method_name.clone()))
                                {
                                    for c in list {
                                        if c.sym.kind == "method"
                                            && !c.sym.modifiers.is_static
                                            && check_member_accessibility(
                                                parsed,
                                                owner_top,
                                                &enclosing_supers,
                                                MemberAccessContext::SelfOrSuper {
                                                    self_id: &enc_id,
                                                },
                                                c.sym.modifiers.visibility,
                                                c.sym.modifiers.is_static,
                                                &c.top_level_owner,
                                                &c.owner_id(),
                                                c.package_name.as_deref(),
                                                &c.root,
                                            )
                                        {
                                            deps.record(&[&c.file_path]);
                                            raw_inst_cands.push(c);
                                        }
                                    }
                                }
                            }
                            cands = prune_proven_overrides(
                                model,
                                raw_inst_cands,
                                &mut deps,
                                &mut waiters,
                            );
                            cands.extend(collect_eligible_inherited_static_methods(
                                model,
                                &static_chain,
                                method_name,
                                parsed,
                                owner_top,
                                &enclosing_supers,
                                MemberAccessContext::SelfOrSuper { self_id: &enc_id },
                                &mut deps,
                                &mut waiters,
                            ));
                        }
                        JavaCallReceiver::Super => {
                            is_super_dispatch = true;
                            let enc_fqn = fqn_for_type(
                                parsed.ext.package_name.as_deref(),
                                &be.owner_type_qname,
                            );
                            let enc_id = TypeIdentity {
                                file_path: parsed.rel_path.clone(),
                                fqn: enc_fqn,
                            };
                            let (supers, disc_ok) = collect_type_supertypes_bfs(
                                model,
                                &enc_id,
                                &mut deps,
                                &mut waiters,
                            );
                            discovery_complete = disc_ok;
                            let mut raw_cands = Vec::new();
                            for st in supers.iter().skip(1) {
                                if let Some(list) =
                                    model.callables_by_owner.get(&(st.clone(), method_name.clone()))
                                {
                                    for c in list {
                                        if c.sym.kind == "method"
                                            && !c.sym.modifiers.is_static
                                            && check_member_accessibility(
                                                parsed,
                                                owner_top,
                                                &enclosing_supers,
                                                MemberAccessContext::SelfOrSuper {
                                                    self_id: &enc_id,
                                                },
                                                c.sym.modifiers.visibility,
                                                c.sym.modifiers.is_static,
                                                &c.top_level_owner,
                                                &c.owner_id(),
                                                c.package_name.as_deref(),
                                                &c.root,
                                            )
                                        {
                                            deps.record(&[&c.file_path]);
                                            raw_cands.push(c);
                                        }
                                    }
                                }
                            }
                            cands = prune_proven_overrides(
                                model,
                                raw_cands,
                                &mut deps,
                                &mut waiters,
                            );
                        }
                        JavaCallReceiver::ExprName(recv_name) => {
                            if let Some(loc_ty) = locals.get(recv_name) {
                                let raw_lt = loc_ty.split('<').next().unwrap_or(loc_ty).trim();
                                match resolve_type_name(
                                    model,
                                    parsed,
                                    &enc_type_qnames,
                                    raw_lt,
                                    &mut deps,
                                    &mut waiters,
                                ) {
                                    TypeLookupOutcome::Resolved(te) => {
                                        let te_id = te.id();
                                        receiver_start_id = Some(te_id.clone());
                                        let (supers, disc_ok) = collect_type_supertypes_bfs(
                                            model,
                                            &te_id,
                                            &mut deps,
                                            &mut waiters,
                                        );
                                        discovery_complete = disc_ok;
                                        let recv_supers: BTreeSet<TypeIdentity> =
                                            supers.iter().cloned().collect();
                                        let mut raw_cands = Vec::new();
                                        for st in &supers {
                                            if let Some(list) = model
                                                .callables_by_owner
                                                .get(&(st.clone(), method_name.clone()))
                                            {
                                                for c in list {
                                                    if c.sym.kind == "method"
                                                        && !c.sym.modifiers.is_static
                                                        && check_member_accessibility(
                                                            parsed,
                                                            owner_top,
                                                            &enclosing_supers,
                                                            MemberAccessContext::ExplicitInstance {
                                                                receiver_supers: &recv_supers,
                                                            },
                                                            c.sym.modifiers.visibility,
                                                            c.sym.modifiers.is_static,
                                                            &c.top_level_owner,
                                                            &c.owner_id(),
                                                            c.package_name.as_deref(),
                                                            &c.root,
                                                        )
                                                    {
                                                        deps.record(&[&c.file_path]);
                                                        raw_cands.push(c);
                                                    }
                                                }
                                            }
                                        }
                                        cands = prune_proven_overrides(
                                            model,
                                            raw_cands,
                                            &mut deps,
                                            &mut waiters,
                                        );
                                    }
                                    TypeLookupOutcome::ExternalCoreJavaLang(_) => {
                                        discovery_complete = false;
                                    }
                                    TypeLookupOutcome::Unresolved(_) => {
                                        discovery_complete = false;
                                    }
                                }
                            } else {
                                // R08: Static method call on type name (walks superclass chain!)
                                match resolve_type_name(
                                    model,
                                    parsed,
                                    &enc_type_qnames,
                                    recv_name,
                                    &mut deps,
                                    &mut waiters,
                                ) {
                                    TypeLookupOutcome::Resolved(te) => {
                                        let te_id = te.id();
                                        receiver_start_id = Some(te_id.clone());
                                        let (chain, disc_ok) = collect_static_class_hierarchy_bfs(
                                            model,
                                            &te_id,
                                            &mut deps,
                                            &mut waiters,
                                        );
                                        discovery_complete = disc_ok;
                                        cands = collect_eligible_inherited_static_methods(
                                            model,
                                            &chain,
                                            method_name,
                                            parsed,
                                            owner_top,
                                            &enclosing_supers,
                                            MemberAccessContext::StaticMember,
                                            &mut deps,
                                            &mut waiters,
                                        );
                                    }
                                    _ => {
                                        discovery_complete = false;
                                    }
                                }
                            }
                        }
                        JavaCallReceiver::ConstructorOf(ty_name) => {
                            match resolve_type_name(
                                model,
                                parsed,
                                &enc_type_qnames,
                                ty_name,
                                &mut deps,
                                &mut waiters,
                            ) {
                                TypeLookupOutcome::Resolved(te) => {
                                    let te_id = te.id();
                                    receiver_start_id = Some(te_id.clone());
                                    let (supers, disc_ok) = collect_type_supertypes_bfs(
                                        model,
                                        &te_id,
                                        &mut deps,
                                        &mut waiters,
                                    );
                                    discovery_complete = disc_ok;
                                    let recv_supers: BTreeSet<TypeIdentity> =
                                        supers.iter().cloned().collect();
                                    let mut raw_cands = Vec::new();
                                    for st in &supers {
                                        if let Some(list) = model
                                            .callables_by_owner
                                            .get(&(st.clone(), method_name.clone()))
                                        {
                                            for c in list {
                                                if c.sym.kind == "method"
                                                    && !c.sym.modifiers.is_static
                                                    && check_member_accessibility(
                                                        parsed,
                                                        owner_top,
                                                        &enclosing_supers,
                                                        MemberAccessContext::ExplicitInstance {
                                                            receiver_supers: &recv_supers,
                                                        },
                                                        c.sym.modifiers.visibility,
                                                        c.sym.modifiers.is_static,
                                                        &c.top_level_owner,
                                                        &c.owner_id(),
                                                        c.package_name.as_deref(),
                                                        &c.root,
                                                    )
                                                {
                                                    deps.record(&[&c.file_path]);
                                                    raw_cands.push(c);
                                                }
                                            }
                                        }
                                    }
                                    cands = prune_proven_overrides(
                                        model,
                                        raw_cands,
                                        &mut deps,
                                        &mut waiters,
                                    );
                                }
                                _ => {
                                    discovery_complete = false;
                                }
                            }
                        }
                        JavaCallReceiver::FieldAccess { .. } | JavaCallReceiver::Dynamic => {
                            discovery_complete = false;
                        }
                    }

                    // J-C03: Incomplete candidate discovery MUST fail closed! No directly-declared exact-match bypass!
                    if !discovery_complete {
                        emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                            file: parsed.rel_path.clone(),
                            enclosing_symbol: Some(src_key.clone()),
                            line: *line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: method_name.clone(),
                            reason: UnresolvedRefReason::ExternalOrMissingModule,
                        })?;
                        continue;
                    }

                    if static_cross_tier_ambiguous {
                        emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                            file: parsed.rel_path.clone(),
                            enclosing_symbol: Some(src_key.clone()),
                            line: *line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: method_name.clone(),
                            reason: UnresolvedRefReason::AmbiguousTarget {
                                candidates: cands
                                    .iter()
                                    .map(|c| c.sym.key.to_canonical_string())
                                    .collect(),
                            },
                        })?;
                        continue;
                    }

                    match select_unique_callable_target(
                        &cands,
                        args,
                        model,
                        parsed,
                        &enc_type_qnames,
                        &caller_tps,
                        &locals,
                        &mut deps,
                        &mut waiters,
                    ) {
                        Ok((Some(winner), conf)) => {
                            if winner.sym.identity_stability
                                == IrIdentityStability::SnapshotOrdinalOnly
                            {
                                emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                                    file: parsed.rel_path.clone(),
                                    enclosing_symbol: Some(src_key.clone()),
                                    line: *line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: method_name.clone(),
                                    reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                                        candidates: vec![winner.sym.key.to_canonical_string()],
                                    },
                                })?;
                            } else {
                                let is_inherited_dispatch = receiver_start_id
                                    .as_ref()
                                    .is_some_and(|start| winner.owner_id() != *start);
                                let prov = if is_super_dispatch {
                                    EdgeProvenanceKind::SuperMethodDispatch
                                } else if is_inherited_dispatch {
                                    EdgeProvenanceKind::InheritedMethodDispatch
                                } else if conf == Confidence::Inferred {
                                    EdgeProvenanceKind::TypeAnnotationMethodDispatch
                                } else if winner.file_path == parsed.rel_path {
                                    EdgeProvenanceKind::LexicalDirectCall
                                } else {
                                    EdgeProvenanceKind::ImportedDirectCall
                                };
                                emit_java_resolution(failure, &mut admission, &mut edges, PartitionEdge::new(
                                    src_key.clone(),
                                    winner.sym.key.to_canonical_string(),
                                    RelationKind::Calls,
                                    prov,
                                    parsed.rel_path.clone(),
                                    *line,
                                    vec![method_name.clone()],
                                ))?;
                            }
                        }
                        Ok((None, _)) => {
                            emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                                file: parsed.rel_path.clone(),
                                enclosing_symbol: Some(src_key.clone()),
                                line: *line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: method_name.clone(),
                                reason: UnresolvedRefReason::SymbolNotFoundInModule,
                            })?;
                        }
                        Err(reason) => {
                            emit_java_resolution(failure, &mut admission, &mut unresolved, UnresolvedReference {
                                file: parsed.rel_path.clone(),
                                enclosing_symbol: Some(src_key.clone()),
                                line: *line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: method_name.clone(),
                                reason,
                            })?;
                        }
                    }
                }
                JavaBodyEvent::FieldRef {
                    receiver,
                    field_name,
                    line,
                } => {
                    enum FieldRecv {
                        SelfType(TypeIdentity),
                        Instance {
                            owner_id: TypeIdentity,
                            recv_supers: BTreeSet<TypeIdentity>,
                        },
                        StaticType(TypeIdentity),
                    }
                    let field_recv_opt = match receiver {
                        JavaCallReceiver::This => Some(FieldRecv::SelfType(TypeIdentity {
                            file_path: parsed.rel_path.clone(),
                            fqn: fqn_for_type(
                                parsed.ext.package_name.as_deref(),
                                &be.owner_type_qname,
                            ),
                        })),
                        JavaCallReceiver::ExprName(n) => {
                            if let Some(lt) = locals.get(n) {
                                let raw_lt = lt.split('<').next().unwrap_or(lt).trim();
                                match resolve_type_name(
                                    model,
                                    parsed,
                                    &enc_type_qnames,
                                    raw_lt,
                                    &mut deps,
                                    &mut waiters,
                                ) {
                                    TypeLookupOutcome::Resolved(te) => {
                                        let te_id = te.id();
                                        let (supers, _) = collect_type_supertypes_bfs(
                                            model,
                                            &te_id,
                                            &mut deps,
                                            &mut waiters,
                                        );
                                        Some(FieldRecv::Instance {
                                            owner_id: te_id,
                                            recv_supers: supers.into_iter().collect(),
                                        })
                                    }
                                    _ => None,
                                }
                            } else {
                                match resolve_type_name(
                                    model,
                                    parsed,
                                    &enc_type_qnames,
                                    n,
                                    &mut deps,
                                    &mut waiters,
                                ) {
                                    TypeLookupOutcome::Resolved(te) => {
                                        Some(FieldRecv::StaticType(te.id()))
                                    }
                                    _ => None,
                                }
                            }
                        }
                        _ => None,
                    };
                    if let Some(frecv) = field_recv_opt {
                        let owner_id = match &frecv {
                            FieldRecv::SelfType(f)
                            | FieldRecv::Instance { owner_id: f, .. }
                            | FieldRecv::StaticType(f) => f.clone(),
                        };
                        if let Some(flist) =
                            model.fields_by_owner.get(&(owner_id, field_name.clone()))
                        {
                            let static_ok = !matches!(frecv, FieldRecv::StaticType(_))
                                || flist[0].sym.modifiers.is_static;
                            let ctx = match &frecv {
                                FieldRecv::SelfType(f) => {
                                    MemberAccessContext::SelfOrSuper { self_id: f }
                                }
                                FieldRecv::Instance { recv_supers, .. } => {
                                    MemberAccessContext::ExplicitInstance {
                                        receiver_supers: recv_supers,
                                    }
                                }
                                FieldRecv::StaticType(_) => MemberAccessContext::StaticMember,
                            };
                            if flist.len() == 1
                                && static_ok
                                && flist[0].sym.identity_stability
                                    == IrIdentityStability::DurableCanonical
                                && check_member_accessibility(
                                    parsed,
                                    owner_top,
                                    &enclosing_supers,
                                    ctx,
                                    flist[0].sym.modifiers.visibility,
                                    flist[0].sym.modifiers.is_static,
                                    &flist[0].top_level_owner,
                                    &flist[0].owner_id(),
                                    flist[0].package_name.as_deref(),
                                    &flist[0].root,
                                )
                            {
                                deps.record(&[&flist[0].file_path]);
                                let prov = if flist[0].file_path == parsed.rel_path {
                                    EdgeProvenanceKind::LexicalSymbolReference
                                } else {
                                    EdgeProvenanceKind::ImportedSymbolReference
                                };
                                emit_java_resolution(failure, &mut admission, &mut edges, PartitionEdge::new(
                                    src_key.clone(),
                                    flist[0].sym.key.to_canonical_string(),
                                    RelationKind::References,
                                    prov,
                                    parsed.rel_path.clone(),
                                    *line,
                                    vec![field_name.clone()],
                                ))?;
                            }
                        }
                    }
                }
                JavaBodyEvent::UnsupportedScopeBarrier { .. } => {}
            }
        }
    }

    if let Some(error) = failure.take() {
        return Err(error);
    }
    let mut deps = deps.rows.expect("completed Java resolution has dependency storage");
    let waiters = waiters.rows.expect("completed Java resolution has waiter storage");
    deps.retain(|path| path != &parsed.rel_path);
    if grouped {
        // Semantic dependencies already represented by the conservative package
        // group can share that representation with the implicit peer relation.
        deps.retain(|path| !model.files_by_path.get(path).is_some_and(|target| {
            target.root.module_root == parsed.root.module_root
                && target.ext.package_name.as_deref().unwrap_or("") == pkg_name
                && target.ext.symbols.iter().any(|symbol| is_package_provider(&symbol.kind))
        }));
    }
    let completeness = if parsed.ext.has_wildcard_import
        || parsed.ext.parse_error_count > 0
        || parsed.ext.parse_status != JavaParseStatus::Ok
    {
        IrResolutionCompleteness::ConservativeApproximate
    } else {
        IrResolutionCompleteness::Complete
    };
    let capability = FileCapability {
        language: "java".to_string(),
        analysis_tier: 2,
        parse_status: parsed.ext.parse_status.as_str().to_string(),
        symbol_resolution: if parsed.ext.parse_status == JavaParseStatus::Failed {
            "unavailable".to_string()
        } else {
            "ast_v2_local".to_string()
        },
        call_graph: if parsed.ext.parse_status == JavaParseStatus::Failed {
            "unavailable".to_string()
        } else {
            "java_ast_v2_cross_file".to_string()
        },
        unresolved_references: unresolved.iter_rows().len() as u32,
    };

    Ok(JavaFileResolution {
        summary: FileIrSummary {
            rel_path: parsed.rel_path.clone(),
            module_name: mod_display,
            content_blake3: parsed.content_blake3.clone(),
            body_fp: parsed.ext.body_fp.clone(),
            resolution_fp: eff_resolution_fp,
            resolution_completeness: completeness,
            has_wildcard_import: parsed.ext.has_wildcard_import,
            parse_error_count: parsed.ext.parse_error_count,
            capability,
        },
        nodes,
        edges,
        unresolved,
        forward_file_deps: deps,
        unresolved_waiters: waiters,
    })
}

#[cfg(any(test, feature = "compact-test-support"))]
fn assemble_java_graph_ir(files: &BTreeMap<String, JavaFileCacheEntry>) -> Result<GraphIr, IrInvariantError> {
    let mut ir = GraphIr::default();
    for (rel, entry) in files {
        let res = &entry.resolved;
        ir.files.insert(rel.clone(), res.summary.clone());
        for (k, n) in &res.nodes {
            ir.nodes.insert(k.clone(), std::sync::Arc::new(n.compact_fields().to_legacy_node(&n.file_path)));
        }
        for e in &res.edges {
            ir.edges.insert(std::sync::Arc::new(e.to_legacy_edge()));
        }
        for u in &res.unresolved {
            ir.unresolved_references.insert(std::sync::Arc::clone(u));
        }
        if !res.forward_file_deps.is_empty() {
            ir.dependencies
                .forward_deps
                .insert(rel.clone(), res.forward_file_deps.clone());
        }
        for wk in &res.unresolved_waiters {
            ir.dependencies
                .unresolved_module_waiters
                .entry(wk.clone())
                .or_default()
                .insert(rel.clone());
        }
    }
    ir.dependencies.rebuild_from_forward();
    ir.validate_invariants()?;
    Ok(ir)
}

#[derive(Debug, Clone)]
#[cfg(any(test, feature = "compact-test-support"))]
pub struct JavaGraphBuilder {
    files: BTreeMap<String, JavaFileCacheEntry>,
    graph: GraphIr,
}

fn affected_java_surface<'a>(
    parsed: impl IntoIterator<Item = &'a JavaParsedFile>,
) -> (BTreeSet<String>, BTreeSet<(String, String)>, BTreeSet<String>) {
    let mut active_waiter_hits = BTreeSet::new();
    let mut affected_pkg_roots = BTreeSet::new();
    let mut affected_type_fqns = BTreeSet::new();
    for parsed in parsed {
        let pkg = parsed.ext.package_name.as_deref().unwrap_or("");
        affected_pkg_roots.insert((parsed.root.module_root.clone(), pkg.to_string()));
        active_waiter_hits.insert(format!("wild:{pkg}"));
        for s in &parsed.ext.symbols {
            if matches!(
                s.kind.as_str(),
                "class" | "interface" | "enum" | "record" | "annotation"
            ) {
                let fqn = fqn_for_type(parsed.ext.package_name.as_deref(), &s.qualified_name);
                affected_type_fqns.insert(fqn.clone());
                active_waiter_hits.insert(format!("fqn:{fqn}"));
                active_waiter_hits.insert(format!("type:{pkg}:{}", s.name));
                active_waiter_hits.insert(format!("swild:{fqn}"));
            }
        }
        if let Some(jm) = &parsed.ext.jpms_module {
            active_waiter_hits.insert(format!("jpms:{}", jm.module_name));
        }
    }
    (active_waiter_hits, affected_pkg_roots, affected_type_fqns)
}

#[cfg(any(test, feature = "compact-test-support"))]
impl JavaGraphBuilder {
    pub fn build_full_from_map(sources: &BTreeMap<String, Vec<u8>>) -> Result<Self, IrInvariantError> {
        Self::build_full_from_map_with_manifests(sources, &BTreeMap::new())
    }

    pub fn build_full_from_map_with_manifests(
        sources: &BTreeMap<String, Vec<u8>>,
        _manifests: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, IrInvariantError> {
        let mut parser = new_java_parser();
        let mut files = BTreeMap::new();
        for (raw_rel, bytes) in sources {
            let rel = normalize_java_rel_path(raw_rel);
            if !rel.ends_with(".java") {
                continue;
            }
            let content_blake3 = hex::encode(blake3::hash(bytes).as_bytes());
            let ext = extract_java_file_with_parser(parser.as_mut(), &rel, bytes);
            let root = classify_java_source_root(&rel);
            let parsed = JavaParsedFile {
                rel_path: rel.clone(),
                content_blake3,
                ext,
                root,
            };
            let placeholder = JavaResolvedFile {
                summary: FileIrSummary {
                    rel_path: rel.clone(),
                    module_name: String::new(),
                    content_blake3: String::new(),
                    body_fp: String::new(),
                    resolution_fp: String::new(),
                    resolution_completeness: IrResolutionCompleteness::Complete,
                    has_wildcard_import: false,
                    parse_error_count: 0,
                    capability: FileCapability {
                        language: "java".into(),
                        analysis_tier: 2,
                        parse_status: "ok".into(),
                        symbol_resolution: "ast_v2_local".into(),
                        call_graph: "java_ast_v2_cross_file".into(),
                        unresolved_references: 0,
                    },
                },
                nodes: BTreeMap::new(),
                edges: BTreeSet::new(),
                unresolved: BTreeSet::new(),
                forward_file_deps: BTreeSet::new(),
                unresolved_waiters: BTreeSet::new(),
            };
            files.insert(rel, JavaFileCacheEntry { parsed, resolved: placeholder });
        }

        let model = JavaWorkspaceModel::from_parsed_files(&files);
        let keys: Vec<String> = files.keys().cloned().collect();
        for k in keys {
            let parsed = files.get(&k).unwrap().parsed.clone();
            let resolved = resolve_java_file(&model, &parsed);
            files.get_mut(&k).unwrap().resolved = resolved;
        }
        let graph = assemble_java_graph_ir(&files)?;
        Ok(Self { files, graph })
    }

    pub fn build_full_from_dir(root: &Path) -> Result<Self, std::io::Error> {
        let mut sources = BTreeMap::new();
        fn walk(
            base: &Path,
            dir: &Path,
            sources: &mut BTreeMap<String, Vec<u8>>,
        ) -> Result<(), std::io::Error> {
            for ent in std::fs::read_dir(dir)? {
                let ent = ent?;
                let p = ent.path();
                let name = ent.file_name();
                let nstr = name.to_string_lossy();
                if p.is_dir() {
                    if !matches!(
                        nstr.as_ref(),
                        ".git" | "target" | ".gradle" | "node_modules" | "__pycache__"
                    ) {
                        walk(base, &p, sources)?;
                    }
                } else if p.is_file() && nstr.ends_with(".java") {
                    let rel = p
                        .strip_prefix(base)
                        .unwrap_or(&p)
                        .to_string_lossy()
                        .replace('\\', "/");
                    sources.insert(rel, std::fs::read(&p)?);
                }
            }
            Ok(())
        }
        walk(root, root, &mut sources)?;
        Self::build_full_from_map(&sources)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
    }

    pub fn graph(&self) -> &GraphIr {
        &self.graph
    }

    pub fn into_graph(self) -> GraphIr {
        self.graph
    }

    pub fn apply_changes(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        _updated_manifests: &BTreeMap<String, Vec<u8>>,
        _removed_manifests: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        self.apply_changes_with_staged_check(
            updated_sources,
            removed_sources,
            _updated_manifests,
            _removed_manifests,
            |_, _| Ok(()),
        )
    }

    pub fn apply_changes_with_staged_check<F>(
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
        let mut next_files = self.files.clone();
        let mut parser: Option<Option<tree_sitter::Parser>> = None;
        let mut parse_call_count = 0u64;
        let mut report = IncrementalUpdateReport::default();

        let mut changed_or_removed_res: BTreeSet<String> = BTreeSet::new();
        let mut body_only_changed: BTreeSet<String> = BTreeSet::new();
        let mut module_info_changed = false;

        for raw_rem in removed_sources {
            let rem = normalize_java_rel_path(raw_rem);
            if next_files.remove(&rem).is_some() {
                changed_or_removed_res.insert(rem.clone());
                report.removed_files.insert(rem.clone());
                if rem.ends_with("module-info.java") {
                    module_info_changed = true;
                }
            }
        }

        for (raw_rel, bytes) in updated_sources {
            let rel = normalize_java_rel_path(raw_rel);
            if !rel.ends_with(".java") {
                continue;
            }
            let content_blake3 = hex::encode(blake3::hash(bytes).as_bytes());
            if let Some(prev) = self.files.get(&rel) {
                if prev.parsed.content_blake3 == content_blake3 {
                    continue;
                }
            }
            report.reparsed_files.insert(rel.clone());
            parse_call_count += 1;
            let p_opt = parser.get_or_insert_with(new_java_parser);
            let ext = extract_java_file_with_parser(p_opt.as_mut(), &rel, bytes);
            let root = classify_java_source_root(&rel);
            if rel.ends_with("module-info.java") {
                module_info_changed = true;
            }
            let is_res_changed = match self.files.get(&rel) {
                None => true,
                Some(prev) => prev.parsed.ext.resolution_fp != ext.resolution_fp,
            };
            if is_res_changed {
                changed_or_removed_res.insert(rel.clone());
            } else {
                body_only_changed.insert(rel.clone());
            }
            let parsed = JavaParsedFile {
                rel_path: rel.clone(),
                content_blake3,
                ext,
                root,
            };
            let placeholder = self
                .files
                .get(&rel)
                .map(|e| e.resolved.clone())
                .unwrap_or_else(|| JavaResolvedFile {
                    summary: FileIrSummary {
                        rel_path: rel.clone(),
                        module_name: String::new(),
                        content_blake3: String::new(),
                        body_fp: String::new(),
                        resolution_fp: String::new(),
                        resolution_completeness: IrResolutionCompleteness::Complete,
                        has_wildcard_import: false,
                        parse_error_count: 0,
                        capability: FileCapability {
                            language: "java".into(),
                            analysis_tier: 2,
                            parse_status: "ok".into(),
                            symbol_resolution: "ast_v2_local".into(),
                            call_graph: "java_ast_v2_cross_file".into(),
                            unresolved_references: 0,
                        },
                    },
                    nodes: BTreeMap::new(),
                    edges: BTreeSet::new(),
                    unresolved: BTreeSet::new(),
                    forward_file_deps: BTreeSet::new(),
                    unresolved_waiters: BTreeSet::new(),
                });
            next_files.insert(rel, JavaFileCacheEntry { parsed, resolved: placeholder });
        }

        let model = JavaWorkspaceModel::from_parsed_files(&next_files);
        let mut to_reresolve = BTreeSet::new();
        for f in &body_only_changed {
            if next_files.contains_key(f) {
                to_reresolve.insert(f.clone());
            }
        }
        for f in &changed_or_removed_res {
            if next_files.contains_key(f) {
                to_reresolve.insert(f.clone());
            }
            for dep in self.graph.dependencies.transitive_dependents(f) {
                if next_files.contains_key(&dep) {
                    to_reresolve.insert(dep);
                }
            }
        }
        if module_info_changed {
            for rel in next_files.keys() {
                to_reresolve.insert(rel.clone());
            }
        } else if !changed_or_removed_res.is_empty() {
            // Conservatively re-resolve any file whose waiters match newly added/changed packages/types/wildcards,
            // same-package peers in the same module root, or files with wildcard imports.
            let (active_waiter_hits, affected_pkg_roots, affected_type_fqns) = affected_java_surface(
                changed_or_removed_res.iter().flat_map(|f| [self.files.get(f), next_files.get(f)])
                    .flatten().map(|entry| &entry.parsed),
            );
            if !affected_type_fqns.is_empty() {
                for (peer_rel, peer_entry) in &self.files {
                    let declares_affected = peer_entry.parsed.ext.symbols.iter().any(|s| {
                        matches!(
                            s.kind.as_str(),
                            "class" | "interface" | "enum" | "record" | "annotation"
                        ) && affected_type_fqns.contains(&fqn_for_type(
                            peer_entry.parsed.ext.package_name.as_deref(),
                            &s.qualified_name,
                        ))
                    });
                    if declares_affected {
                        if next_files.contains_key(peer_rel) {
                            to_reresolve.insert(peer_rel.clone());
                        }
                        for dep in self.graph.dependencies.transitive_dependents(peer_rel) {
                            if next_files.contains_key(&dep) {
                                to_reresolve.insert(dep);
                            }
                        }
                    }
                }
            }
            for wk in active_waiter_hits {
                if let Some(waiter_files) = self.graph.dependencies.unresolved_module_waiters.get(&wk) {
                    for wf in waiter_files {
                        if next_files.contains_key(wf) {
                            to_reresolve.insert(wf.clone());
                        }
                    }
                }
            }
            for (rel, entry) in &next_files {
                let pkg = entry.parsed.ext.package_name.as_deref().unwrap_or("");
                if entry.parsed.ext.has_wildcard_import
                    || affected_pkg_roots.contains(&(entry.parsed.root.module_root.clone(), pkg.to_string()))
                {
                    to_reresolve.insert(rel.clone());
                }
            }
        }

        for rel in &to_reresolve {
            if let Some(entry) = next_files.get_mut(rel) {
                entry.resolved = resolve_java_file(&model, &entry.parsed);
                report.reresolved_files.insert(rel.clone());
            }
        }

        let next_graph = assemble_java_graph_ir(&next_files)?;
        let surviving: BTreeSet<String> = next_files.keys().cloned().collect();
        let unchanged_reused_files: BTreeSet<String> = surviving
            .difference(&report.reresolved_files)
            .cloned()
            .collect();
        let parse_reused_file_count = surviving.difference(&report.reparsed_files).count() as u64;
        let fully_reused_file_count = unchanged_reused_files.len() as u64;
        report.unchanged_reused_files = unchanged_reused_files;
        report.parsed_file_count = report.reparsed_files.len() as u64;
        report.parse_reused_file_count = parse_reused_file_count;
        report.resolved_file_count = report.reresolved_files.len() as u64;
        report.fully_reused_file_count = fully_reused_file_count;
        report.parser_init_count = if parser.is_some() { 1 } else { 0 };
        report.parse_call_count = parse_call_count;
        let approx_changed: BTreeSet<String> = changed_or_removed_res
            .iter()
            .filter(|f| {
                self.files.get(*f).is_some_and(|e| {
                    e.parsed.ext.has_wildcard_import
                        || e.parsed.ext.parse_error_count > 0
                        || e.parsed.ext.parse_status != JavaParseStatus::Ok
                }) || next_files.get(*f).is_some_and(|e| {
                    e.parsed.ext.has_wildcard_import
                        || e.parsed.ext.parse_error_count > 0
                        || e.parsed.ext.parse_status != JavaParseStatus::Ok
                })
            })
            .cloned()
            .collect();
        if !approx_changed.is_empty() {
            report.conservative_fallback_triggered = true;
        }
        verify_p1_ir_01_postcondition(
            &self.graph.dependencies,
            &next_graph.dependencies,
            &approx_changed,
            &surviving,
            &report,
        )?;
        check_fn(&next_graph, &report)?;
        self.files = next_files;
        self.graph = next_graph;
        Ok(report)
    }

    pub(crate) fn export_cache_entries(&self) -> Result<Vec<ExportedPartitionFile>, IrCacheError> {
        let mut providers_by_group: BTreeMap<(&str, &str), BTreeSet<&str>> = BTreeMap::new();
        for entry in self.files.values() {
            if entry
                .parsed
                .ext
                .symbols
                .iter()
                .any(|s| is_package_provider(&s.kind))
            {
                let pkg = entry.parsed.ext.package_name.as_deref().unwrap_or("");
                providers_by_group
                    .entry((entry.parsed.root.module_root.as_str(), pkg))
                    .or_default()
                    .insert(entry.parsed.rel_path.as_str());
            }
        }
        self.files
            .values()
            .map(|entry| {
                let pkg = entry.parsed.ext.package_name.as_deref().unwrap_or("");
                let peers = providers_by_group.get(&(entry.parsed.root.module_root.as_str(), pkg));
                encode_cache_row(&entry.parsed, &entry.resolved, peers)
            })
            .collect()
    }

    pub(crate) fn from_hydrated_entries(
        entries: &[&HydratedPartitionFile],
        _manifests: BTreeMap<String, Vec<u8>>,
        max_blob_bytes: usize,
        max_total_bytes: usize,
        decoded_acc: &mut usize,
    ) -> Result<Self, IrCacheError> {
        let mut files = BTreeMap::new();
        let mut providers_by_group: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
        for h in entries {
            let (parsed, resolved) = decode_verified_java_file(
                h, max_blob_bytes, max_total_bytes, decoded_acc,
            )?;
            if parsed.ext.symbols.iter().any(|s| is_package_provider(&s.kind)) {
                let pkg = parsed.ext.package_name.as_deref().unwrap_or("").to_string();
                providers_by_group
                    .entry((parsed.root.module_root.clone(), pkg))
                    .or_default()
                    .push(h.rel_path.clone());
            }
            files.insert(h.rel_path.clone(), JavaFileCacheEntry { parsed, resolved });
        }
        for (rel, entry) in &mut files {
            let pkg = entry.parsed.ext.package_name.as_deref().unwrap_or("").to_string();
            if let Some(peers) = providers_by_group.get(&(entry.parsed.root.module_root.clone(), pkg)) {
                for peer in peers {
                    if peer != rel {
                        entry.resolved.forward_file_deps.insert(peer.clone());
                    }
                }
            }
        }
        let graph = assemble_java_graph_ir(&files)?;
        Ok(Self { files, graph })
    }
}

fn java_dep_group(parsed: &JavaParsedFile) -> priornoesis_storage::CachedDepGroupRow {
    let pkg = parsed.ext.package_name.as_deref().unwrap_or("");
    let role = if parsed.ext.symbols.iter().any(|s| is_package_provider(&s.kind)) {
        "provider"
    } else {
        "consumer"
    };
    priornoesis_storage::CachedDepGroupRow {
        rel_path: parsed.rel_path.clone(),
        group_kind: "java_pkg".to_string(),
        group_key: format!("{}\0{}", parsed.root.module_root, pkg),
        role: role.to_string(),
    }
}
#[cfg(any(test, feature = "compact-test-support"))]

fn decode_verified_java_file(
    h: &HydratedPartitionFile, max_blob_bytes: usize, max_total_bytes: usize,
    decoded_acc: &mut usize,
) -> Result<(JavaParsedFile, JavaResolvedFile), IrCacheError> {
    decode_verified_java_payloads(
        h, &h.parsed_payload, &h.resolved_payload, max_blob_bytes, max_total_bytes, decoded_acc,
    )
}

fn decode_verified_java_file_admitted(
    h: &HydratedPartitionFile,
    limits: priornoesis_storage::IrCacheLimits,
    decoded_acc: &mut usize,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<((JavaParsedFile, JavaResolvedFile), crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    let (max_blob, max_total) = (limits.max_blob_bytes, limits.max_total_hydrated_bytes);
    let parsed_bytes = h.parsed_payload_admitted(limits, gov)?;
    let resolved_bytes = h.resolved_payload_admitted(limits, gov)?;
    let (parsed, mut guard) = decode_java_parsed_admitted(&parsed_bytes, max_blob, max_total, decoded_acc, &h.rel_path, gov, false)?;
    drop(parsed_bytes);
    let (resolved, resolved_guard) = decode_java_resolved_admitted(&resolved_bytes, max_blob, max_total, decoded_acc, &h.rel_path, gov)?;
    drop(resolved_bytes);
    guard.absorb(resolved_guard);
    let _validation = crate::ir_cache::admit_cache_working_set(gov, "java-cached-validation", &[(1, java_validation_bytes(&parsed)?)])?;
    check_java_metadata(h, &parsed, &resolved)?;
    Ok(((parsed, resolved), guard))
}

fn check_java_metadata(h: &HydratedPartitionFile, parsed: &JavaParsedFile, resolved: &JavaResolvedFile) -> Result<(), IrCacheError> {
    let expected_group = java_dep_group(parsed);
    if parsed.rel_path != h.rel_path
        || resolved.summary.rel_path != h.rel_path
        || parsed.content_blake3 != h.content_blake3
        || parsed.ext.body_fp != h.body_fp
        || parsed.ext.resolution_fp != h.file_resolution_fp
        || resolved.summary.resolution_fp != h.resolution_fp
        || resolved.forward_file_deps != h.expected_file_deps
        || h.expected_dep_group.as_ref() != Some(&expected_group)
        || resolved.unresolved_waiters != h.expected_waiter_keys
    {
        return Err(IrCacheError::Integrity(format!(
            "hydrated Java cache metadata mismatch for '{}'",
            h.rel_path
        )));
    }
    Ok(())
}
#[cfg(any(test, feature = "compact-test-support"))]

fn decode_verified_java_payloads(
    h: &HydratedPartitionFile,
    parsed_payload: &[u8],
    resolved_payload: &[u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
) -> Result<(JavaParsedFile, JavaResolvedFile), IrCacheError> {
    let parsed_inner = unframe_java_payload(
        parsed_payload,
        max_blob_bytes,
        max_total_bytes,
        decoded_acc,
        &h.rel_path,
    )?;
    let resolved_inner = unframe_java_payload(
        resolved_payload,
        max_blob_bytes,
        max_total_bytes,
        decoded_acc,
        &h.rel_path,
    )?;
    let parsed_dto: JavaParsedFileDto =
        decode_rkyv(parsed_inner, max_blob_bytes, max_total_bytes, decoded_acc)?;
    let resolved_dto: JavaResolvedFileDto =
        decode_rkyv(resolved_inner, max_blob_bytes, max_total_bytes, decoded_acc)?;
    let parsed: JavaParsedFile = parsed_dto.into();
    let resolved = JavaResolvedFile::try_from(resolved_dto)?;
    check_java_metadata(h, &parsed, &resolved)?;
    Ok((parsed, resolved))
}

#[allow(dead_code)]
fn frame_java_payload(raw_rkyv: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(JAVA_IR_HEADER_LEN + raw_rkyv.len());
    out.extend_from_slice(JAVA_IR_BLOB_MAGIC);
    out.extend_from_slice(&JAVA_IR_CACHE_FORMAT_VER.to_le_bytes());
    out.extend_from_slice(&raw_rkyv);
    out
}

fn unframe_java_payload<'a>(
    bytes: &'a [u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
    rel_path: &str,
) -> Result<&'a [u8], IrCacheError> {
    if bytes.len() > max_blob_bytes {
        return Err(IrCacheError::CapExceeded(format!(
            "blob len {} exceeds max_blob_bytes {max_blob_bytes}",
            bytes.len()
        )));
    }
    let next_acc = decoded_acc.saturating_add(JAVA_IR_HEADER_LEN);
    if next_acc > max_total_bytes {
        return Err(IrCacheError::CapExceeded(format!(
            "total decoded bytes {next_acc} exceeds max_total_hydrated_bytes {max_total_bytes}"
        )));
    }
    if bytes.len() < JAVA_IR_HEADER_LEN || &bytes[..8] != JAVA_IR_BLOB_MAGIC {
        return Err(IrCacheError::IncompatiblePartition(format!(
            "Java cache payload missing JAVAIRV magic for '{rel_path}'"
        )));
    }
    let _ = JAVA_SEMANTICS_COMPAT_VER;
    let ver = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if ver != JAVA_IR_CACHE_FORMAT_VER {
        return Err(IrCacheError::IncompatiblePartition(format!(
            "Java cache payload version {ver} != expected {JAVA_IR_CACHE_FORMAT_VER} for '{rel_path}'"
        )));
    }
    *decoded_acc = next_acc;
    Ok(&bytes[JAVA_IR_HEADER_LEN..])
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct JavaTypeSpecDto {
    normalized_source: String,
    base_raw_type: String,
    is_primitive: bool,
    array_dims: u8,
}

impl From<&JavaTypeSpec> for JavaTypeSpecDto {
    fn from(t: &JavaTypeSpec) -> Self {
        Self {
            normalized_source: t.normalized_source.clone(),
            base_raw_type: t.base_raw_type.clone(),
            is_primitive: t.is_primitive,
            array_dims: t.array_dims,
        }
    }
}

impl From<JavaTypeSpecDto> for JavaTypeSpec {
    fn from(d: JavaTypeSpecDto) -> Self {
        Self {
            normalized_source: d.normalized_source,
            base_raw_type: d.base_raw_type,
            is_primitive: d.is_primitive,
            array_dims: d.array_dims,
        }
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct JavaParamSpecDto {
    name: Option<String>,
    ty: JavaTypeSpecDto,
    is_varargs: bool,
}

impl From<&JavaParamSpec> for JavaParamSpecDto {
    fn from(p: &JavaParamSpec) -> Self {
        Self {
            name: p.name.clone(),
            ty: JavaTypeSpecDto::from(&p.ty),
            is_varargs: p.is_varargs,
        }
    }
}

impl From<JavaParamSpecDto> for JavaParamSpec {
    fn from(d: JavaParamSpecDto) -> Self {
        Self {
            name: d.name,
            ty: d.ty.into(),
            is_varargs: d.is_varargs,
        }
    }
}

type CallableParamsDto = (
    Vec<JavaParamSpecDto>,
    bool,
    bool,
    Option<JavaTypeSpecDto>,
    String,
);
type ResolvedEdgeDto = (String, String, u8, u8, u8, String, u32, Vec<String>);
type UnresolvedRefDto = (String, Option<String>, u32, u8, String, u8, String, Vec<String>);

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct JavaJpmsRequiresDto {
    module_name: String,
    is_transitive: bool,
    is_static: bool,
    line: u32,
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct JavaJpmsExportsDto {
    package_name: String,
    to_modules: Vec<String>,
    line: u32,
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct JavaJpmsModuleDto {
    module_name: String,
    is_open: bool,
    requires: Vec<JavaJpmsRequiresDto>,
    exports: Vec<JavaJpmsExportsDto>,
    opens: Vec<JavaJpmsExportsDto>,
    uses: Vec<String>,
    provides: Vec<(String, Vec<String>)>,
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
enum JavaCallReceiverDto {
    Implicit,
    This,
    Super,
    ExprName(String),
    FieldAccess { base: String, field: String },
    ConstructorOf(String),
    Dynamic,
}

impl From<&JavaCallReceiver> for JavaCallReceiverDto {
    fn from(r: &JavaCallReceiver) -> Self {
        match r {
            JavaCallReceiver::Implicit => Self::Implicit,
            JavaCallReceiver::This => Self::This,
            JavaCallReceiver::Super => Self::Super,
            JavaCallReceiver::ExprName(s) => Self::ExprName(s.clone()),
            JavaCallReceiver::FieldAccess { base, field } => Self::FieldAccess {
                base: base.clone(),
                field: field.clone(),
            },
            JavaCallReceiver::ConstructorOf(s) => Self::ConstructorOf(s.clone()),
            JavaCallReceiver::Dynamic => Self::Dynamic,
        }
    }
}

impl From<JavaCallReceiverDto> for JavaCallReceiver {
    fn from(d: JavaCallReceiverDto) -> Self {
        match d {
            JavaCallReceiverDto::Implicit => Self::Implicit,
            JavaCallReceiverDto::This => Self::This,
            JavaCallReceiverDto::Super => Self::Super,
            JavaCallReceiverDto::ExprName(s) => Self::ExprName(s),
            JavaCallReceiverDto::FieldAccess { base, field } => Self::FieldAccess { base, field },
            JavaCallReceiverDto::ConstructorOf(s) => Self::ConstructorOf(s),
            JavaCallReceiverDto::Dynamic => Self::Dynamic,
        }
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
enum JavaArgExprDto {
    IntLit,
    LongLit,
    FloatLit,
    DoubleLit,
    BoolLit,
    CharLit,
    StringLit,
    NullLit,
    ArrayCreation { elem_type: String, dims: u8 },
    Ident(String),
    Unknown,
}

impl From<&JavaArgExpr> for JavaArgExprDto {
    fn from(a: &JavaArgExpr) -> Self {
        match a {
            JavaArgExpr::IntLit => Self::IntLit,
            JavaArgExpr::LongLit => Self::LongLit,
            JavaArgExpr::FloatLit => Self::FloatLit,
            JavaArgExpr::DoubleLit => Self::DoubleLit,
            JavaArgExpr::BoolLit => Self::BoolLit,
            JavaArgExpr::CharLit => Self::CharLit,
            JavaArgExpr::StringLit => Self::StringLit,
            JavaArgExpr::NullLit => Self::NullLit,
            JavaArgExpr::ArrayCreation { elem_type, dims } => Self::ArrayCreation {
                elem_type: elem_type.clone(),
                dims: *dims,
            },
            JavaArgExpr::Ident(s) => Self::Ident(s.clone()),
            JavaArgExpr::Unknown => Self::Unknown,
        }
    }
}

impl From<JavaArgExprDto> for JavaArgExpr {
    fn from(d: JavaArgExprDto) -> Self {
        match d {
            JavaArgExprDto::IntLit => Self::IntLit,
            JavaArgExprDto::LongLit => Self::LongLit,
            JavaArgExprDto::FloatLit => Self::FloatLit,
            JavaArgExprDto::DoubleLit => Self::DoubleLit,
            JavaArgExprDto::BoolLit => Self::BoolLit,
            JavaArgExprDto::CharLit => Self::CharLit,
            JavaArgExprDto::StringLit => Self::StringLit,
            JavaArgExprDto::NullLit => Self::NullLit,
            JavaArgExprDto::ArrayCreation { elem_type, dims } => {
                Self::ArrayCreation { elem_type, dims }
            }
            JavaArgExprDto::Ident(s) => Self::Ident(s),
            JavaArgExprDto::Unknown => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
enum JavaBodyEventDto {
    ScopeEnter,
    ScopeExit,
    LocalBind {
        name: String,
        type_expr: String,
    },
    MethodCall {
        receiver: JavaCallReceiverDto,
        method_name: String,
        args: Vec<JavaArgExprDto>,
        line: u32,
    },
    ConstructorCall {
        target_type: String,
        is_anonymous: bool,
        args: Vec<JavaArgExprDto>,
        line: u32,
    },
    MethodRef {
        target: String,
        method_name: String,
        line: u32,
    },
    FieldRef {
        receiver: JavaCallReceiverDto,
        field_name: String,
        line: u32,
    },
    TypeRef {
        type_expr: String,
        line: u32,
    },
    UnsupportedScopeBarrier {
        kind: String,
        line: u32,
    },
}

impl From<&JavaBodyEvent> for JavaBodyEventDto {
    fn from(e: &JavaBodyEvent) -> Self {
        match e {
            JavaBodyEvent::ScopeEnter => Self::ScopeEnter,
            JavaBodyEvent::ScopeExit => Self::ScopeExit,
            JavaBodyEvent::LocalBind { name, type_expr } => Self::LocalBind {
                name: name.clone(),
                type_expr: type_expr.clone(),
            },
            JavaBodyEvent::MethodCall {
                receiver,
                method_name,
                args,
                line,
            } => Self::MethodCall {
                receiver: JavaCallReceiverDto::from(receiver),
                method_name: method_name.clone(),
                args: args.iter().map(JavaArgExprDto::from).collect(),
                line: *line,
            },
            JavaBodyEvent::ConstructorCall {
                target_type,
                is_anonymous,
                args,
                line,
            } => Self::ConstructorCall {
                target_type: target_type.clone(),
                is_anonymous: *is_anonymous,
                args: args.iter().map(JavaArgExprDto::from).collect(),
                line: *line,
            },
            JavaBodyEvent::MethodRef {
                target,
                method_name,
                line,
            } => Self::MethodRef {
                target: target.clone(),
                method_name: method_name.clone(),
                line: *line,
            },
            JavaBodyEvent::FieldRef {
                receiver,
                field_name,
                line,
            } => Self::FieldRef {
                receiver: JavaCallReceiverDto::from(receiver),
                field_name: field_name.clone(),
                line: *line,
            },
            JavaBodyEvent::TypeRef { type_expr, line } => Self::TypeRef {
                type_expr: type_expr.clone(),
                line: *line,
            },
            JavaBodyEvent::UnsupportedScopeBarrier { kind, line } => {
                Self::UnsupportedScopeBarrier {
                    kind: kind.clone(),
                    line: *line,
                }
            }
        }
    }
}

impl From<JavaBodyEventDto> for JavaBodyEvent {
    fn from(d: JavaBodyEventDto) -> Self {
        match d {
            JavaBodyEventDto::ScopeEnter => Self::ScopeEnter,
            JavaBodyEventDto::ScopeExit => Self::ScopeExit,
            JavaBodyEventDto::LocalBind { name, type_expr } => Self::LocalBind { name, type_expr },
            JavaBodyEventDto::MethodCall {
                receiver,
                method_name,
                args,
                line,
            } => Self::MethodCall {
                receiver: receiver.into(),
                method_name,
                args: args.into_iter().map(Into::into).collect(),
                line,
            },
            JavaBodyEventDto::ConstructorCall {
                target_type,
                is_anonymous,
                args,
                line,
            } => Self::ConstructorCall {
                target_type,
                is_anonymous,
                args: args.into_iter().map(Into::into).collect(),
                line,
            },
            JavaBodyEventDto::MethodRef {
                target,
                method_name,
                line,
            } => Self::MethodRef {
                target,
                method_name,
                line,
            },
            JavaBodyEventDto::FieldRef {
                receiver,
                field_name,
                line,
            } => Self::FieldRef {
                receiver: receiver.into(),
                field_name,
                line,
            },
            JavaBodyEventDto::TypeRef { type_expr, line } => Self::TypeRef { type_expr, line },
            JavaBodyEventDto::UnsupportedScopeBarrier { kind, line } => {
                Self::UnsupportedScopeBarrier { kind, line }
            }
        }
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct JavaCallableBodyEventsDto {
    enclosing_key: String,
    owner_type_qname: String,
    is_static: bool,
    events: Vec<JavaBodyEventDto>,
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct JavaSymbolDto {
    key_canonical: String,
    name: String,
    container: Option<String>,
    qualified_name: String,
    kind: String,
    start_line: u32,
    end_line: u32,
    header_start_byte: u64,
    decl_start_byte: u64,
    decl_end_byte: u64,
    stmt_end_byte: u64,
    name_start_byte: u64,
    name_end_byte: u64,
    stability: u8,
    has_parse_error: bool,
    fingerprint_raw: Option<String>,
    docstring: Option<String>,
    visibility: u8,
    is_static: bool,
    is_final: bool,
    is_abstract: bool,
    is_default: bool,
    is_sealed: bool,
    is_non_sealed: bool,
    annotations: Vec<String>,
    type_params: Vec<(String, Vec<String>)>,
    callable_params: Option<CallableParamsDto>,
    field_type: Option<JavaTypeSpecDto>,
    record_components: Vec<JavaParamSpecDto>,
    erased_collision_detected: bool,
}

impl From<&JavaSymbol> for JavaSymbolDto {
    fn from(s: &JavaSymbol) -> Self {
        Self {
            key_canonical: s.key.to_canonical_string(),
            name: s.name.clone(),
            container: s.container.clone(),
            qualified_name: s.qualified_name.clone(),
            kind: s.kind.clone(),
            start_line: s.start_line,
            end_line: s.end_line,
            header_start_byte: s.header_start_byte as u64,
            decl_start_byte: s.decl_start_byte as u64,
            decl_end_byte: s.decl_end_byte as u64,
            stmt_end_byte: s.stmt_end_byte as u64,
            name_start_byte: s.name_start_byte as u64,
            name_end_byte: s.name_end_byte as u64,
            stability: if s.identity_stability == IrIdentityStability::SnapshotOrdinalOnly { 1 } else { 0 },
            has_parse_error: s.has_parse_error,
            fingerprint_raw: s.fingerprint.as_ref().map(|f| f.as_storage_string()),
            docstring: s.docstring.clone(),
            visibility: match s.modifiers.visibility {
                JavaVisibility::Public => 0,
                JavaVisibility::Protected => 1,
                JavaVisibility::PackagePrivate => 2,
                JavaVisibility::Private => 3,
            },
            is_static: s.modifiers.is_static,
            is_final: s.modifiers.is_final,
            is_abstract: s.modifiers.is_abstract,
            is_default: s.modifiers.is_default,
            is_sealed: s.modifiers.is_sealed,
            is_non_sealed: s.modifiers.is_non_sealed,
            annotations: s.modifiers.annotations.clone(),
            type_params: s.type_params.iter().map(|tp| (tp.name.clone(), tp.bounds.clone())).collect(),
            callable_params: s.callable.as_ref().map(|c| {
                (
                    c.params.iter().map(JavaParamSpecDto::from).collect(),
                    c.is_varargs,
                    c.is_compact_record_constructor,
                    c.return_type.as_ref().map(JavaTypeSpecDto::from),
                    c.normalized_full_sig.clone(),
                )
            }),
            field_type: s.field_type.as_ref().map(JavaTypeSpecDto::from),
            record_components: s.record_components.iter().map(JavaParamSpecDto::from).collect(),
            erased_collision_detected: s.erased_collision_detected,
        }
    }
}

impl From<JavaSymbolDto> for JavaSymbol {
    fn from(d: JavaSymbolDto) -> Self {
        let key = SymbolKey::from_canonical_string(&d.key_canonical).unwrap_or(SymbolKey {
            rel_path: String::new(),
            container: d.container.clone(),
            name: d.name.clone(),
            kind: d.kind.clone(),
            sig_hash: None,
        });
        Self {
            key,
            name: d.name,
            container: d.container,
            qualified_name: d.qualified_name,
            kind: d.kind,
            start_line: d.start_line,
            end_line: d.end_line,
            header_start_byte: d.header_start_byte as usize,
            decl_start_byte: d.decl_start_byte as usize,
            decl_end_byte: d.decl_end_byte as usize,
            stmt_end_byte: d.stmt_end_byte as usize,
            name_start_byte: d.name_start_byte as usize,
            name_end_byte: d.name_end_byte as usize,
            identity_stability: if d.stability == 1 {
                IrIdentityStability::SnapshotOrdinalOnly
            } else {
                IrIdentityStability::DurableCanonical
            },
            has_parse_error: d.has_parse_error,
            fingerprint: d.fingerprint_raw.as_deref().and_then(|raw| {
                let meta = Fingerprint::parse_ast_v2(raw)?;
                let bytes = hex::decode(&meta.hash_hex).ok()?;
                let arr: [u8; 16] = bytes.try_into().ok()?;
                Some(Fingerprint::AstV2 {
                    lang: meta.lang,
                    normalizer_ver: meta.normalizer_ver,
                    grammar_epoch: meta.grammar_epoch,
                    blake3_128: arr,
                })
            }),
            docstring: d.docstring,
            modifiers: JavaModifiers {
                visibility: match d.visibility {
                    0 => JavaVisibility::Public,
                    1 => JavaVisibility::Protected,
                    3 => JavaVisibility::Private,
                    _ => JavaVisibility::PackagePrivate,
                },
                is_static: d.is_static,
                is_final: d.is_final,
                is_abstract: d.is_abstract,
                is_default: d.is_default,
                is_sealed: d.is_sealed,
                is_non_sealed: d.is_non_sealed,
                annotations: d.annotations,
            },
            type_params: d
                .type_params
                .into_iter()
                .map(|(name, bounds)| JavaTypeParamSpec { name, bounds })
                .collect(),
            callable: d.callable_params.map(|(ps, iv, ic, rt, sig)| JavaCallableMeta {
                params: ps.into_iter().map(Into::into).collect(),
                is_varargs: iv,
                is_compact_record_constructor: ic,
                return_type: rt.map(Into::into),
                normalized_full_sig: sig,
            }),
            field_type: d.field_type.map(Into::into),
            record_components: d.record_components.into_iter().map(Into::into).collect(),
            erased_collision_detected: d.erased_collision_detected,
        }
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct JavaParsedFileDto {
    rel_path: String,
    content_blake3: String,
    package_name: Option<String>,
    is_module_info: bool,
    is_package_info: bool,
    jpms_module: Option<JavaJpmsModuleDto>,
    imports: Vec<(String, bool, bool, u32)>,
    symbols: Vec<JavaSymbolDto>,
    heritage: Vec<(String, u8, String, u32)>,
    type_refs: Vec<(Option<String>, String, bool, u32)>,
    body_events: Vec<JavaCallableBodyEventsDto>,
    parse_status: u8,
    parse_error_count: u32,
    has_wildcard_import: bool,
    body_fp: String,
    resolution_fp: String,
    root_id: String,
    module_root: String,
    root_kind: u8,
}

impl From<&JavaParsedFile> for JavaParsedFileDto {
    fn from(p: &JavaParsedFile) -> Self {
        Self {
            rel_path: p.rel_path.clone(),
            content_blake3: p.content_blake3.clone(),
            package_name: p.ext.package_name.clone(),
            is_module_info: p.ext.is_module_info,
            is_package_info: p.ext.is_package_info,
            jpms_module: p.ext.jpms_module.as_ref().map(|jm| JavaJpmsModuleDto {
                module_name: jm.module_name.clone(),
                is_open: jm.is_open,
                requires: jm
                    .requires
                    .iter()
                    .map(|r| JavaJpmsRequiresDto {
                        module_name: r.module_name.clone(),
                        is_transitive: r.is_transitive,
                        is_static: r.is_static,
                        line: r.line,
                    })
                    .collect(),
                exports: jm
                    .exports
                    .iter()
                    .map(|e| JavaJpmsExportsDto {
                        package_name: e.package_name.clone(),
                        to_modules: e.to_modules.clone(),
                        line: e.line,
                    })
                    .collect(),
                opens: jm
                    .opens
                    .iter()
                    .map(|o| JavaJpmsExportsDto {
                        package_name: o.package_name.clone(),
                        to_modules: o.to_modules.clone(),
                        line: o.line,
                    })
                    .collect(),
                uses: jm.uses.clone(),
                provides: jm.provides.clone(),
            }),
            imports: p
                .ext
                .imports
                .iter()
                .map(|i| (i.raw_path.clone(), i.is_static, i.is_wildcard, i.line))
                .collect(),
            symbols: p.ext.symbols.iter().map(JavaSymbolDto::from).collect(),
            heritage: p
                .ext
                .heritage
                .iter()
                .map(|h| {
                    (
                        h.owner_qualified_name.clone(),
                        match h.kind {
                            JavaHeritageKind::ExtendsClass => 0,
                            JavaHeritageKind::ImplementsInterface => 1,
                            JavaHeritageKind::ExtendsInterface => 2,
                            JavaHeritageKind::Permits => 3,
                        },
                        h.target_type.clone(),
                        h.line,
                    )
                })
                .collect(),
            type_refs: p
                .ext
                .type_refs
                .iter()
                .map(|tr| (tr.enclosing_symbol.clone(), tr.type_expr.clone(), tr.is_annotation, tr.line))
                .collect(),
            body_events: p
                .ext
                .body_events
                .iter()
                .map(|be| JavaCallableBodyEventsDto {
                    enclosing_key: be.enclosing_key.clone(),
                    owner_type_qname: be.owner_type_qname.clone(),
                    is_static: be.is_static,
                    events: be.events.iter().map(JavaBodyEventDto::from).collect(),
                })
                .collect(),
            parse_status: match p.ext.parse_status {
                JavaParseStatus::Ok => 0,
                JavaParseStatus::PartialError => 1,
                JavaParseStatus::Failed => 2,
            },
            parse_error_count: p.ext.parse_error_count,
            has_wildcard_import: p.ext.has_wildcard_import,
            body_fp: p.ext.body_fp.clone(),
            resolution_fp: p.ext.resolution_fp.clone(),
            root_id: p.root.root_id.clone(),
            module_root: p.root.module_root.clone(),
            root_kind: match p.root.kind {
                JavaSourceRootKind::Main => 0,
                JavaSourceRootKind::Test => 1,
            },
        }
    }
}

impl From<JavaParsedFileDto> for JavaParsedFile {
    fn from(d: JavaParsedFileDto) -> Self {
        let ext = JavaFileExtraction {
            rel_path: d.rel_path.clone(),
            package_name: d.package_name,
            is_module_info: d.is_module_info,
            is_package_info: d.is_package_info,
            jpms_module: d.jpms_module.map(|jm| JavaJpmsModuleInfo {
                module_name: jm.module_name,
                is_open: jm.is_open,
                requires: jm
                    .requires
                    .into_iter()
                    .map(|r| JavaJpmsRequires {
                        module_name: r.module_name,
                        is_transitive: r.is_transitive,
                        is_static: r.is_static,
                        line: r.line,
                    })
                    .collect(),
                exports: jm
                    .exports
                    .into_iter()
                    .map(|e| JavaJpmsExports {
                        package_name: e.package_name,
                        to_modules: e.to_modules,
                        line: e.line,
                    })
                    .collect(),
                opens: jm
                    .opens
                    .into_iter()
                    .map(|o| JavaJpmsExports {
                        package_name: o.package_name,
                        to_modules: o.to_modules,
                        line: o.line,
                    })
                    .collect(),
                uses: jm.uses,
                provides: jm.provides,
            }),
            imports: d
                .imports
                .into_iter()
                .map(|(raw_path, is_static, is_wildcard, line)| JavaImportSpec {
                    raw_path,
                    is_static,
                    is_wildcard,
                    line,
                })
                .collect(),
            symbols: d.symbols.into_iter().map(Into::into).collect(),
            heritage: d
                .heritage
                .into_iter()
                .map(|(owner_qualified_name, k, target_type, line)| JavaHeritageSpec {
                    owner_qualified_name,
                    kind: match k {
                        1 => JavaHeritageKind::ImplementsInterface,
                        2 => JavaHeritageKind::ExtendsInterface,
                        3 => JavaHeritageKind::Permits,
                        _ => JavaHeritageKind::ExtendsClass,
                    },
                    target_type,
                    line,
                })
                .collect(),
            type_refs: d
                .type_refs
                .into_iter()
                .map(|(enclosing_symbol, type_expr, is_annotation, line)| JavaTypeRefSite {
                    enclosing_symbol,
                    type_expr,
                    is_annotation,
                    line,
                })
                .collect(),
            body_events: d
                .body_events
                .into_iter()
                .map(|be| JavaCallableBodyEvents {
                    enclosing_key: be.enclosing_key,
                    owner_type_qname: be.owner_type_qname,
                    is_static: be.is_static,
                    events: be.events.into_iter().map(Into::into).collect(),
                })
                .collect(),
            parse_status: match d.parse_status {
                1 => JavaParseStatus::PartialError,
                2 => JavaParseStatus::Failed,
                _ => JavaParseStatus::Ok,
            },
            parse_error_count: d.parse_error_count,
            has_wildcard_import: d.has_wildcard_import,
            body_fp: d.body_fp,
            resolution_fp: d.resolution_fp,
        };
        Self {
            rel_path: d.rel_path,
            content_blake3: d.content_blake3,
            ext,
            root: JavaRootIdentity {
                root_id: d.root_id,
                module_root: d.module_root,
                kind: if d.root_kind == 1 {
                    JavaSourceRootKind::Test
                } else {
                    JavaSourceRootKind::Main
                },
            },
        }
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct JavaIrNodeDto {
    canonical_key: String,
    file_path: String,
    module_name: String,
    container: Option<String>,
    name: String,
    qualified_name: String,
    kind: String,
    start_line: u32,
    end_line: u32,
    is_mod: bool,
    is_ord: bool,
    has_parse_error: bool,
    ast_v2_fp: Option<String>,
    resolution_fp: String,
    docstring: Option<String>,
}

impl JavaIrNodeDto {
    fn compact_fields(&self) -> crate::compact_ir::CompactNodeFields<'_> {
        crate::compact_ir::CompactNodeFields {
            canonical_key: &self.canonical_key,
            module_name: &self.module_name,
            container: self.container.as_deref(),
            name: &self.name,
            qualified_name: &self.qualified_name,
            kind: &self.kind,
            start_line: self.start_line,
            end_line: self.end_line,
            identity_kind: if self.is_mod { NodeIdentityKind::Module } else { NodeIdentityKind::Symbol },
            identity_stability: if self.is_ord {
                IrIdentityStability::SnapshotOrdinalOnly
            } else {
                IrIdentityStability::DurableCanonical
            },
            has_parse_error: self.has_parse_error,
            ast_v2_fp: self.ast_v2_fp.as_deref(),
            resolution_fp: &self.resolution_fp,
            docstring: self.docstring.as_deref(),
        }
    }
}


#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct JavaResolvedFileDto {
    rel_path: String,
    module_name: String,
    content_blake3: String,
    body_fp: String,
    resolution_fp: String,
    completeness: u8,
    has_wildcard_import: bool,
    parse_error_count: u32,
    cap_language: String,
    cap_tier: u8,
    cap_parse_status: String,
    cap_sym_res: String,
    cap_call_graph: String,
    cap_unresolved: u32,
    nodes: Vec<JavaIrNodeDto>,
    edges: Vec<ResolvedEdgeDto>,
    unresolved: Vec<UnresolvedRefDto>,
    forward_file_deps: Vec<String>,
    unresolved_waiters: Vec<String>,
}

fn encode_prov_kind(k: EdgeProvenanceKind) -> Result<u8, IrCacheError> {
    match k {
        EdgeProvenanceKind::ExplicitImportModule => Ok(0),
        EdgeProvenanceKind::ExplicitFromImportSymbol => Ok(1),
        EdgeProvenanceKind::LexicalDirectCall => Ok(2),
        EdgeProvenanceKind::ImportedDirectCall => Ok(3),
        EdgeProvenanceKind::ExplicitClassBase => Ok(4),
        EdgeProvenanceKind::LexicalSymbolReference => Ok(5),
        EdgeProvenanceKind::ImportedSymbolReference => Ok(6),
        EdgeProvenanceKind::DecoratorReference => Ok(7),
        EdgeProvenanceKind::TypeAnnotationReference => Ok(8),
        EdgeProvenanceKind::WildcardImportResolution => Ok(9),
        EdgeProvenanceKind::ConstructorBindingMethodDispatch => Ok(10),
        EdgeProvenanceKind::TypeAnnotationMethodDispatch => Ok(11),
        EdgeProvenanceKind::InheritedMethodDispatch => Ok(12),
        EdgeProvenanceKind::ImplementsInterface => Ok(13),
        EdgeProvenanceKind::InterfaceExtends => Ok(14),
        EdgeProvenanceKind::SuperMethodDispatch => Ok(15),
        other => Err(IrCacheError::Codec(format!(
            "unsupported Java EdgeProvenanceKind in codec: {other:?}"
        ))),
    }
}

fn decode_prov_kind(v: u8) -> Result<EdgeProvenanceKind, IrCacheError> {
    match v {
        0 => Ok(EdgeProvenanceKind::ExplicitImportModule),
        1 => Ok(EdgeProvenanceKind::ExplicitFromImportSymbol),
        2 => Ok(EdgeProvenanceKind::LexicalDirectCall),
        3 => Ok(EdgeProvenanceKind::ImportedDirectCall),
        4 => Ok(EdgeProvenanceKind::ExplicitClassBase),
        5 => Ok(EdgeProvenanceKind::LexicalSymbolReference),
        6 => Ok(EdgeProvenanceKind::ImportedSymbolReference),
        7 => Ok(EdgeProvenanceKind::DecoratorReference),
        8 => Ok(EdgeProvenanceKind::TypeAnnotationReference),
        9 => Ok(EdgeProvenanceKind::WildcardImportResolution),
        10 => Ok(EdgeProvenanceKind::ConstructorBindingMethodDispatch),
        11 => Ok(EdgeProvenanceKind::TypeAnnotationMethodDispatch),
        12 => Ok(EdgeProvenanceKind::InheritedMethodDispatch),
        13 => Ok(EdgeProvenanceKind::ImplementsInterface),
        14 => Ok(EdgeProvenanceKind::InterfaceExtends),
        15 => Ok(EdgeProvenanceKind::SuperMethodDispatch),
        other => Err(IrCacheError::Codec(format!(
            "unknown Java EdgeProvenanceKind tag: {other}"
        ))),
    }
}

impl JavaResolvedFileDto {
#[cfg(any(test, feature = "compact-test-support"))]
    fn from_rows<'a>(
        summary: &FileIrSummary,
        nodes: impl Iterator<Item = &'a JavaIrNodeDto>,
        edges: impl ExactSizeIterator<Item = &'a PartitionEdge>,
        unresolved: impl ExactSizeIterator<Item = &'a UnresolvedReference>,
        forward_file_deps: impl Iterator<Item = &'a String>,
        unresolved_waiters: impl Iterator<Item = &'a String>,
    ) -> Result<Self, IrCacheError> {
        let mut encoded_edges = Vec::with_capacity(edges.len());
        for e in edges {
            encoded_edges.push((
                e.src.clone(),
                e.dst.clone(),
                e.fields().relation as u8,
                if e.fields().confidence == Confidence::Extracted { 0 } else { 1 },
                encode_prov_kind(e.fields().kind)?,
                e.site_file.clone(),
                e.site_line,
                e.evidence.clone(),
            ));
        }
        let mut encoded_unresolved = Vec::with_capacity(unresolved.len());
        for u in unresolved {
            let kind = match u.kind {
                UnresolvedRefKind::Import => 0,
                UnresolvedRefKind::Call => 1,
                UnresolvedRefKind::Inheritance => 2,
                UnresolvedRefKind::Reference => 3,
            };
            let (rk, detail, cands) = match &u.reason {
                UnresolvedRefReason::ExternalOrMissingModule => (0, String::new(), Vec::new()),
                UnresolvedRefReason::SymbolNotFoundInModule => (1, String::new(), Vec::new()),
                UnresolvedRefReason::UnboundName => (2, String::new(), Vec::new()),
                UnresolvedRefReason::AmbiguousTarget { candidates } => {
                    (3, String::new(), candidates.clone())
                }
                UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } => {
                    (4, String::new(), candidates.clone())
                }
                UnresolvedRefReason::WildcardSourceUnavailable => (5, String::new(), Vec::new()),
                UnresolvedRefReason::UnsupportedBuildConfig { detail } => {
                    (6, detail.clone(), Vec::new())
                }
                UnresolvedRefReason::DynamicCallee => (7, String::new(), Vec::new()),
                UnresolvedRefReason::DynamicReceiver => (8, String::new(), Vec::new()),
                UnresolvedRefReason::ParseErrorInSite => (9, String::new(), Vec::new()),
                UnresolvedRefReason::ReExportCycle => (10, String::new(), Vec::new()),
                UnresolvedRefReason::DynamicImportOrRequire => (11, String::new(), Vec::new()),
                UnresolvedRefReason::MacroOrCfgUnsupported => (12, String::new(), Vec::new()),
                UnresolvedRefReason::UnrepresentableSymbolName => (13, String::new(), Vec::new()),
            };
            encoded_unresolved.push((
                u.file.clone(),
                u.enclosing_symbol.clone(),
                u.line,
                kind,
                u.raw_target.clone(),
                rk,
                detail,
                cands,
            ));
        }
        Ok(Self {
            rel_path: summary.rel_path.clone(),
            module_name: summary.module_name.clone(),
            content_blake3: summary.content_blake3.clone(),
            body_fp: summary.body_fp.clone(),
            resolution_fp: summary.resolution_fp.clone(),
            completeness: if summary.resolution_completeness == IrResolutionCompleteness::Complete {
                0
            } else {
                1
            },
            has_wildcard_import: summary.has_wildcard_import,
            parse_error_count: summary.parse_error_count,
            cap_language: summary.capability.language.clone(),
            cap_tier: summary.capability.analysis_tier,
            cap_parse_status: summary.capability.parse_status.clone(),
            cap_sym_res: summary.capability.symbol_resolution.clone(),
            cap_call_graph: summary.capability.call_graph.clone(),
            cap_unresolved: summary.capability.unresolved_references,
            nodes: nodes.cloned().collect(),
            edges: encoded_edges,
            unresolved: encoded_unresolved,
            forward_file_deps: forward_file_deps.cloned().collect(),
            unresolved_waiters: unresolved_waiters.cloned().collect(),
        })
    }
}

impl TryFrom<JavaResolvedFileDto> for JavaResolvedFile {
    type Error = IrCacheError;

    fn try_from(d: JavaResolvedFileDto) -> Result<Self, IrCacheError> {
        let nodes = d.nodes.into_iter().map(|node| {
            (node.canonical_key.clone(), std::sync::Arc::new(node))
        }).collect();
        let mut edges = BTreeSet::new();
        for (src, dst, rel_u8, _conf_u8, pk_u8, site_file, site_line, evidence) in d.edges {
            let rel = match rel_u8 {
                0 => RelationKind::Calls,
                1 => RelationKind::ImportsFrom,
                2 => RelationKind::Inherits,
                3 => RelationKind::References,
                4 => RelationKind::IndirectCall,
                5 => RelationKind::RationaleFor,
                other => {
                    return Err(IrCacheError::Codec(format!(
                        "unknown Java RelationKind tag: {other}"
                    )))
                }
            };
            edges.insert(PartitionEdge::new(
                src,
                dst,
                rel,
                decode_prov_kind(pk_u8)?,
                site_file,
                site_line,
                evidence,
            ));
        }
        let mut unresolved = BTreeSet::new();
        for (file, enclosing_symbol, line, kind_u8, raw_target, rk, detail, candidates) in
            d.unresolved
        {
            let kind = match kind_u8 {
                0 => UnresolvedRefKind::Import,
                1 => UnresolvedRefKind::Call,
                2 => UnresolvedRefKind::Inheritance,
                3 => UnresolvedRefKind::Reference,
                other => {
                    return Err(IrCacheError::Codec(format!(
                        "unknown Java UnresolvedRefKind tag: {other}"
                    )))
                }
            };
            let reason = match rk {
                0 => UnresolvedRefReason::ExternalOrMissingModule,
                1 => UnresolvedRefReason::SymbolNotFoundInModule,
                2 => UnresolvedRefReason::UnboundName,
                3 => UnresolvedRefReason::AmbiguousTarget { candidates },
                4 => UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates },
                5 => UnresolvedRefReason::WildcardSourceUnavailable,
                6 => UnresolvedRefReason::UnsupportedBuildConfig { detail },
                7 => UnresolvedRefReason::DynamicCallee,
                8 => UnresolvedRefReason::DynamicReceiver,
                9 => UnresolvedRefReason::ParseErrorInSite,
                10 => UnresolvedRefReason::ReExportCycle,
                11 => UnresolvedRefReason::DynamicImportOrRequire,
                12 => UnresolvedRefReason::MacroOrCfgUnsupported,
                13 => UnresolvedRefReason::UnrepresentableSymbolName,
                other => {
                    return Err(IrCacheError::Codec(format!(
                        "unknown Java UnresolvedRefReason tag: {other}"
                    )))
                }
            };
            unresolved.insert(UnresolvedReference {
                file,
                enclosing_symbol,
                line,
                kind,
                raw_target,
                reason,
            });
        }
        Ok(Self {
            summary: FileIrSummary {
                rel_path: d.rel_path,
                module_name: d.module_name,
                content_blake3: d.content_blake3,
                body_fp: d.body_fp,
                resolution_fp: d.resolution_fp,
                resolution_completeness: if d.completeness == 0 {
                    IrResolutionCompleteness::Complete
                } else {
                    IrResolutionCompleteness::ConservativeApproximate
                },
                has_wildcard_import: d.has_wildcard_import,
                parse_error_count: d.parse_error_count,
                capability: FileCapability {
                    language: d.cap_language,
                    analysis_tier: d.cap_tier,
                    parse_status: d.cap_parse_status,
                    symbol_resolution: d.cap_sym_res,
                    call_graph: d.cap_call_graph,
                    unresolved_references: d.cap_unresolved,
                },
            },
            nodes,
            edges: edges.into_iter().map(std::sync::Arc::new).collect(),
            unresolved: unresolved.into_iter().map(std::sync::Arc::new).collect(),
            forward_file_deps: d.forward_file_deps.into_iter().collect(),
            unresolved_waiters: d.unresolved_waiters.into_iter().collect(),
        })
    }
}


crate::ir_cache::decode_heap_struct! {
    JavaTypeSpecDto => ArchivedJavaTypeSpecDto { normalized_source, base_raw_type, is_primitive, array_dims };
    JavaParamSpecDto => ArchivedJavaParamSpecDto { name, ty, is_varargs };
    JavaJpmsRequiresDto => ArchivedJavaJpmsRequiresDto { module_name, is_transitive, is_static, line };
    JavaJpmsExportsDto => ArchivedJavaJpmsExportsDto { package_name, to_modules, line };
    JavaJpmsModuleDto => ArchivedJavaJpmsModuleDto { module_name, is_open, requires, exports, opens, uses, provides };
    JavaCallableBodyEventsDto => ArchivedJavaCallableBodyEventsDto { enclosing_key, owner_type_qname, is_static, events };
    JavaSymbolDto => ArchivedJavaSymbolDto {
        key_canonical, name, container, qualified_name, kind, start_line, end_line, header_start_byte,
        decl_start_byte, decl_end_byte, stmt_end_byte, name_start_byte, name_end_byte, stability, has_parse_error,
        fingerprint_raw, docstring, visibility, is_static, is_final, is_abstract, is_default, is_sealed,
        is_non_sealed, annotations, type_params, callable_params, field_type, record_components,
        erased_collision_detected,
    };
    JavaParsedFileDto => ArchivedJavaParsedFileDto {
        rel_path, content_blake3, package_name, is_module_info, is_package_info, jpms_module, imports, symbols,
        heritage, type_refs, body_events, parse_status, parse_error_count, has_wildcard_import, body_fp,
        resolution_fp, root_id, module_root, root_kind,
    };
    JavaIrNodeDto => ArchivedJavaIrNodeDto {
        canonical_key, file_path, module_name, container, name, qualified_name, kind, start_line, end_line, is_mod,
        is_ord, has_parse_error, ast_v2_fp, resolution_fp, docstring,
    };
    JavaResolvedFileDto => ArchivedJavaResolvedFileDto {
        rel_path, module_name, content_blake3, body_fp, resolution_fp, completeness, has_wildcard_import,
        parse_error_count, cap_language, cap_tier, cap_parse_status, cap_sym_res, cap_call_graph, cap_unresolved,
        nodes, edges, unresolved, forward_file_deps, unresolved_waiters,
    };
}
crate::ir_cache::decode_heap_enum! {
    JavaCallReceiverDto => ArchivedJavaCallReceiverDto {
        Implicit, This, Super, ExprName(name: String), FieldAccess { base: String, field: String },
        ConstructorOf(name: String), Dynamic,
    }
}
crate::ir_cache::decode_heap_enum! {
    JavaArgExprDto => ArchivedJavaArgExprDto {
        IntLit, LongLit, FloatLit, DoubleLit, BoolLit, CharLit, StringLit, NullLit,
        ArrayCreation { elem_type: String, dims: u8 }, Ident(name: String), Unknown,
    }
}
crate::ir_cache::decode_heap_enum! {
    JavaBodyEventDto => ArchivedJavaBodyEventDto {
        ScopeEnter, ScopeExit,
        LocalBind { name: String, type_expr: String },
        MethodCall { receiver: JavaCallReceiverDto, method_name: String, args: Vec<JavaArgExprDto>, line: u32 },
        ConstructorCall { target_type: String, is_anonymous: bool, args: Vec<JavaArgExprDto>, line: u32 },
        MethodRef { target: String, method_name: String, line: u32 },
        FieldRef { receiver: JavaCallReceiverDto, field_name: String, line: u32 },
        TypeRef { type_expr: String, line: u32 },
        UnsupportedScopeBarrier { kind: String, line: u32 },
    }
}

/// Owned bytes `JavaParsedFile::from` allocates beyond the consumed DTO:
/// the path copy, JPMS, import, symbol, heritage, type-ref, body-event,
/// argument, type-parameter and parameter vectors; each symbol key (parsed,
/// or rebuilt from copied fields) and fingerprint parsing.
fn java_parsed_conversion_bytes(
    archived: &ArchivedJavaParsedFileDto, acc: &mut crate::ir_cache::DecodeBytes,
) -> Result<(), crate::resource::ResourceBudgetError> {
    acc.text(&archived.rel_path)?;
    if let Some(module) = archived.jpms_module.as_ref() {
        acc.rows::<JavaJpmsRequires>(module.requires.len())?;
        acc.rows::<JavaJpmsExports>(module.exports.len() + module.opens.len())?;
    }
    acc.rows::<JavaImportSpec>(archived.imports.len())?;
    acc.rows::<JavaSymbol>(archived.symbols.len())?;
    for symbol in archived.symbols.iter() {
        let rebuilt = symbol.container.as_ref().map_or(0, |c| c.len())
            .saturating_add(symbol.name.len()).saturating_add(symbol.kind.len());
        acc.add(rebuilt.max(symbol.key_canonical.len()))?;
        if let Some(fp) = symbol.fingerprint_raw.as_ref() {
            acc.add(fp.len())?;
            acc.add(32 + 16)?;
        }
        acc.rows::<JavaTypeParamSpec>(symbol.type_params.len())?;
        if let Some(callable) = symbol.callable_params.as_ref() {
            acc.rows::<JavaParamSpec>(callable.0.len())?;
        }
        acc.rows::<JavaParamSpec>(symbol.record_components.len())?;
    }
    acc.rows::<JavaHeritageSpec>(archived.heritage.len())?;
    acc.rows::<JavaTypeRefSite>(archived.type_refs.len())?;
    acc.rows::<JavaCallableBodyEvents>(archived.body_events.len())?;
    for body in archived.body_events.iter() {
        acc.rows::<JavaBodyEvent>(body.events.len())?;
        for event in body.events.iter() {
            match event {
                ArchivedJavaBodyEventDto::MethodCall { args, .. } | ArchivedJavaBodyEventDto::ConstructorCall { args, .. } => {
                    acc.rows::<JavaArgExpr>(args.len())?;
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// Owned bytes `JavaResolvedFile::try_from` allocates beyond the consumed
/// DTO: the node map with cloned keys and shared node allocations; the edge
/// and unresolved sets, both as owned rows and as shared rows; and the
/// dependency and waiter sets.
fn java_resolved_conversion_bytes(
    archived: &ArchivedJavaResolvedFileDto, acc: &mut crate::ir_cache::DecodeBytes,
) -> Result<(), crate::resource::ResourceBudgetError> {
    use std::sync::Arc;
    acc.collect_tree::<String, Arc<JavaIrNodeDto>>(archived.nodes.len())?;
    archived.nodes.iter().try_for_each(|node| acc.text(&node.canonical_key))?;
    acc.arcs::<JavaIrNodeDto>(archived.nodes.len())?;
    acc.tree::<PartitionEdge, ()>(archived.edges.len())?;
    acc.arcs::<PartitionEdge>(archived.edges.len())?;
    acc.collect_tree::<Arc<PartitionEdge>, ()>(archived.edges.len())?;
    acc.tree::<UnresolvedReference, ()>(archived.unresolved.len())?;
    acc.arcs::<UnresolvedReference>(archived.unresolved.len())?;
    acc.collect_tree::<Arc<UnresolvedReference>, ()>(archived.unresolved.len())?;
    acc.collect_tree::<String, ()>(archived.forward_file_deps.len())?;
    acc.collect_tree::<String, ()>(archived.unresolved_waiters.len())
}

/// Temporaries of `java_dep_group` during metadata validation.
fn java_validation_bytes(parsed: &JavaParsedFile) -> Result<usize, crate::resource::ResourceBudgetError> {
    let mut acc = crate::ir_cache::DecodeBytes::default();
    acc.add(parsed.rel_path.len())?;
    acc.add("java_pkg".len() + "consumer".len())?;
    let pkg = parsed.ext.package_name.as_deref().map_or(0, str::len);
    acc.grown_text(crate::partition_driver::add_work(parsed.root.module_root.len(), pkg + 1, "java-cached-validation")?)?;
    Ok(acc.bytes())
}

fn decode_java_parsed_admitted(
    payload: &[u8], max_blob: usize, max_total: usize, decoded_acc: &mut usize, path: &str,
    gov: &mut crate::resource::ResourceGovernor, source: bool,
) -> Result<(JavaParsedFile, crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    let inner = unframe_java_payload(payload, max_blob, max_total, decoded_acc, path)?;
    crate::ir_cache::decode_rkyv_admitted::<JavaParsedFileDto, _, _>(
        inner, max_blob, max_total, decoded_acc, gov, "java-cached-parsed", source,
        java_parsed_conversion_bytes, |dto| Ok(dto.into()),
    )
}

fn decode_java_resolved_admitted(
    payload: &[u8], max_blob: usize, max_total: usize, decoded_acc: &mut usize, path: &str,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<(JavaResolvedFile, crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    let inner = unframe_java_payload(payload, max_blob, max_total, decoded_acc, path)?;
    crate::ir_cache::decode_rkyv_admitted::<JavaResolvedFileDto, _, _>(
        inner, max_blob, max_total, decoded_acc, gov, "java-cached-resolution", false,
        java_resolved_conversion_bytes, JavaResolvedFile::try_from,
    )
}

use crate::ir_cache::BudgetClone;
type CacheBudget<'g> = crate::ir_cache::CacheEncodeBudget<'g>;
type CacheBudgetResult<T> = Result<T, crate::ir_cache::CompactCacheLoadError>;

impl crate::ir_cache::BudgetFrom<JavaTypeSpec> for JavaTypeSpecDto {
    fn budget_from(bg: &mut crate::ir_cache::CacheEncodeBudget<'_>, t: &JavaTypeSpec) -> Result<Self, crate::ir_cache::CompactCacheLoadError> {
        Ok({
        Self {
            normalized_source: t.normalized_source.budget_clone(bg)?,
            base_raw_type: t.base_raw_type.budget_clone(bg)?,
            is_primitive: t.is_primitive,
            array_dims: t.array_dims,
        }
    })
    }
}

impl crate::ir_cache::BudgetFrom<JavaParamSpec> for JavaParamSpecDto {
    fn budget_from(bg: &mut crate::ir_cache::CacheEncodeBudget<'_>, p: &JavaParamSpec) -> Result<Self, crate::ir_cache::CompactCacheLoadError> {
        Ok({
        Self {
            name: p.name.budget_clone(bg)?,
            ty: JavaTypeSpecDto::from(&p.ty),
            is_varargs: p.is_varargs,
        }
    })
    }
}

impl crate::ir_cache::BudgetFrom<JavaCallReceiver> for JavaCallReceiverDto {
    fn budget_from(bg: &mut crate::ir_cache::CacheEncodeBudget<'_>, r: &JavaCallReceiver) -> Result<Self, crate::ir_cache::CompactCacheLoadError> {
        Ok({
        match r {
            JavaCallReceiver::Implicit => Self::Implicit,
            JavaCallReceiver::This => Self::This,
            JavaCallReceiver::Super => Self::Super,
            JavaCallReceiver::ExprName(s) => Self::ExprName(s.budget_clone(bg)?),
            JavaCallReceiver::FieldAccess { base, field } => Self::FieldAccess {
                base: base.budget_clone(bg)?,
                field: field.budget_clone(bg)?,
            },
            JavaCallReceiver::ConstructorOf(s) => Self::ConstructorOf(s.budget_clone(bg)?),
            JavaCallReceiver::Dynamic => Self::Dynamic,
        }
    })
    }
}

impl crate::ir_cache::BudgetFrom<JavaArgExpr> for JavaArgExprDto {
    fn budget_from(bg: &mut crate::ir_cache::CacheEncodeBudget<'_>, a: &JavaArgExpr) -> Result<Self, crate::ir_cache::CompactCacheLoadError> {
        Ok({
        match a {
            JavaArgExpr::IntLit => Self::IntLit,
            JavaArgExpr::LongLit => Self::LongLit,
            JavaArgExpr::FloatLit => Self::FloatLit,
            JavaArgExpr::DoubleLit => Self::DoubleLit,
            JavaArgExpr::BoolLit => Self::BoolLit,
            JavaArgExpr::CharLit => Self::CharLit,
            JavaArgExpr::StringLit => Self::StringLit,
            JavaArgExpr::NullLit => Self::NullLit,
            JavaArgExpr::ArrayCreation { elem_type, dims } => Self::ArrayCreation {
                elem_type: elem_type.budget_clone(bg)?,
                dims: *dims,
            },
            JavaArgExpr::Ident(s) => Self::Ident(s.budget_clone(bg)?),
            JavaArgExpr::Unknown => Self::Unknown,
        }
    })
    }
}

impl crate::ir_cache::BudgetFrom<JavaBodyEvent> for JavaBodyEventDto {
    fn budget_from(bg: &mut crate::ir_cache::CacheEncodeBudget<'_>, e: &JavaBodyEvent) -> Result<Self, crate::ir_cache::CompactCacheLoadError> {
        Ok({
        match e {
            JavaBodyEvent::ScopeEnter => Self::ScopeEnter,
            JavaBodyEvent::ScopeExit => Self::ScopeExit,
            JavaBodyEvent::LocalBind { name, type_expr } => Self::LocalBind {
                name: name.budget_clone(bg)?,
                type_expr: type_expr.budget_clone(bg)?,
            },
            JavaBodyEvent::MethodCall {
                receiver,
                method_name,
                args,
                line,
            } => Self::MethodCall {
                receiver: JavaCallReceiverDto::from(receiver),
                method_name: method_name.budget_clone(bg)?,
                args: bg.vec(args.iter(), |bg, v| <JavaArgExprDto as crate::ir_cache::BudgetFrom<_>>::budget_from(bg, v))?,
                line: *line,
            },
            JavaBodyEvent::ConstructorCall {
                target_type,
                is_anonymous,
                args,
                line,
            } => Self::ConstructorCall {
                target_type: target_type.budget_clone(bg)?,
                is_anonymous: *is_anonymous,
                args: bg.vec(args.iter(), |bg, v| <JavaArgExprDto as crate::ir_cache::BudgetFrom<_>>::budget_from(bg, v))?,
                line: *line,
            },
            JavaBodyEvent::MethodRef {
                target,
                method_name,
                line,
            } => Self::MethodRef {
                target: target.budget_clone(bg)?,
                method_name: method_name.budget_clone(bg)?,
                line: *line,
            },
            JavaBodyEvent::FieldRef {
                receiver,
                field_name,
                line,
            } => Self::FieldRef {
                receiver: JavaCallReceiverDto::from(receiver),
                field_name: field_name.budget_clone(bg)?,
                line: *line,
            },
            JavaBodyEvent::TypeRef { type_expr, line } => Self::TypeRef {
                type_expr: type_expr.budget_clone(bg)?,
                line: *line,
            },
            JavaBodyEvent::UnsupportedScopeBarrier { kind, line } => {
                Self::UnsupportedScopeBarrier {
                    kind: kind.budget_clone(bg)?,
                    line: *line,
                }
            }
        }
    })
    }
}

impl crate::ir_cache::BudgetFrom<JavaSymbol> for JavaSymbolDto {
    fn budget_from(bg: &mut crate::ir_cache::CacheEncodeBudget<'_>, s: &JavaSymbol) -> Result<Self, crate::ir_cache::CompactCacheLoadError> {
        Ok({
        Self {
            key_canonical: bg.concat(&s.key.canonical_parts())?,
            name: s.name.budget_clone(bg)?,
            container: s.container.budget_clone(bg)?,
            qualified_name: s.qualified_name.budget_clone(bg)?,
            kind: s.kind.budget_clone(bg)?,
            start_line: s.start_line,
            end_line: s.end_line,
            header_start_byte: s.header_start_byte as u64,
            decl_start_byte: s.decl_start_byte as u64,
            decl_end_byte: s.decl_end_byte as u64,
            stmt_end_byte: s.stmt_end_byte as u64,
            name_start_byte: s.name_start_byte as u64,
            name_end_byte: s.name_end_byte as u64,
            stability: if s.identity_stability == IrIdentityStability::SnapshotOrdinalOnly { 1 } else { 0 },
            has_parse_error: s.has_parse_error,
            fingerprint_raw: s.fingerprint.as_ref().map(|f| bg.fingerprint_storage(f)).transpose()?,
            docstring: s.docstring.budget_clone(bg)?,
            visibility: match s.modifiers.visibility {
                JavaVisibility::Public => 0,
                JavaVisibility::Protected => 1,
                JavaVisibility::PackagePrivate => 2,
                JavaVisibility::Private => 3,
            },
            is_static: s.modifiers.is_static,
            is_final: s.modifiers.is_final,
            is_abstract: s.modifiers.is_abstract,
            is_default: s.modifiers.is_default,
            is_sealed: s.modifiers.is_sealed,
            is_non_sealed: s.modifiers.is_non_sealed,
            annotations: s.modifiers.annotations.budget_clone(bg)?,
            type_params: bg.vec(s.type_params.iter(), |bg, tp| Ok((tp.name.budget_clone(bg)?, tp.bounds.budget_clone(bg)?)))?,
            callable_params: s.callable.as_ref().map(|c| -> CacheBudgetResult<_> { Ok({
                (
                    bg.vec(c.params.iter(), |bg, v| <JavaParamSpecDto as crate::ir_cache::BudgetFrom<_>>::budget_from(bg, v))?,
                    c.is_varargs,
                    c.is_compact_record_constructor,
                    c.return_type.as_ref().map(|v| <JavaTypeSpecDto as crate::ir_cache::BudgetFrom<_>>::budget_from(bg, v)).transpose()?,
                    c.normalized_full_sig.budget_clone(bg)?,
                )
            }) }).transpose()?,
            field_type: s.field_type.as_ref().map(|v| <JavaTypeSpecDto as crate::ir_cache::BudgetFrom<_>>::budget_from(bg, v)).transpose()?,
            record_components: bg.vec(s.record_components.iter(), |bg, v| <JavaParamSpecDto as crate::ir_cache::BudgetFrom<_>>::budget_from(bg, v))?,
            erased_collision_detected: s.erased_collision_detected,
        }
    })
    }
}

impl crate::ir_cache::BudgetFrom<JavaParsedFile> for JavaParsedFileDto {
    fn budget_from(bg: &mut crate::ir_cache::CacheEncodeBudget<'_>, p: &JavaParsedFile) -> Result<Self, crate::ir_cache::CompactCacheLoadError> {
        Ok({
        Self {
            rel_path: p.rel_path.budget_clone(bg)?,
            content_blake3: p.content_blake3.budget_clone(bg)?,
            package_name: p.ext.package_name.budget_clone(bg)?,
            is_module_info: p.ext.is_module_info,
            is_package_info: p.ext.is_package_info,
            jpms_module: p.ext.jpms_module.as_ref().map(|jm| -> CacheBudgetResult<_> { Ok(JavaJpmsModuleDto {
                module_name: jm.module_name.budget_clone(bg)?,
                is_open: jm.is_open,
                requires: bg.vec(jm.requires.iter(), |bg, r| Ok(JavaJpmsRequiresDto {
                        module_name: r.module_name.budget_clone(bg)?,
                        is_transitive: r.is_transitive,
                        is_static: r.is_static,
                        line: r.line,
                    }))?,
                exports: bg.vec(jm.exports.iter(), |bg, e| Ok(JavaJpmsExportsDto {
                        package_name: e.package_name.budget_clone(bg)?,
                        to_modules: e.to_modules.budget_clone(bg)?,
                        line: e.line,
                    }))?,
                opens: bg.vec(jm.opens.iter(), |bg, o| Ok(JavaJpmsExportsDto {
                        package_name: o.package_name.budget_clone(bg)?,
                        to_modules: o.to_modules.budget_clone(bg)?,
                        line: o.line,
                    }))?,
                uses: jm.uses.budget_clone(bg)?,
                provides: jm.provides.budget_clone(bg)?,
            }) }).transpose()?,
            imports: bg.vec(p.ext.imports.iter(), |bg, i| Ok((i.raw_path.budget_clone(bg)?, i.is_static, i.is_wildcard, i.line)))?,
            symbols: bg.vec(p.ext.symbols.iter(), |bg, v| <JavaSymbolDto as crate::ir_cache::BudgetFrom<_>>::budget_from(bg, v))?,
            heritage: bg.vec(p.ext.heritage.iter(), |bg, h| Ok({
                    (
                        h.owner_qualified_name.budget_clone(bg)?,
                        match h.kind {
                            JavaHeritageKind::ExtendsClass => 0,
                            JavaHeritageKind::ImplementsInterface => 1,
                            JavaHeritageKind::ExtendsInterface => 2,
                            JavaHeritageKind::Permits => 3,
                        },
                        h.target_type.budget_clone(bg)?,
                        h.line,
                    )
                }))?,
            type_refs: bg.vec(p.ext.type_refs.iter(), |bg, tr| Ok((tr.enclosing_symbol.budget_clone(bg)?, tr.type_expr.budget_clone(bg)?, tr.is_annotation, tr.line)))?,
            body_events: bg.vec(p.ext.body_events.iter(), |bg, be| Ok(JavaCallableBodyEventsDto {
                    enclosing_key: be.enclosing_key.budget_clone(bg)?,
                    owner_type_qname: be.owner_type_qname.budget_clone(bg)?,
                    is_static: be.is_static,
                    events: bg.vec(be.events.iter(), |bg, v| <JavaBodyEventDto as crate::ir_cache::BudgetFrom<_>>::budget_from(bg, v))?,
                }))?,
            parse_status: match p.ext.parse_status {
                JavaParseStatus::Ok => 0,
                JavaParseStatus::PartialError => 1,
                JavaParseStatus::Failed => 2,
            },
            parse_error_count: p.ext.parse_error_count,
            has_wildcard_import: p.ext.has_wildcard_import,
            body_fp: p.ext.body_fp.budget_clone(bg)?,
            resolution_fp: p.ext.resolution_fp.budget_clone(bg)?,
            root_id: p.root.root_id.budget_clone(bg)?,
            module_root: p.root.module_root.budget_clone(bg)?,
            root_kind: match p.root.kind {
                JavaSourceRootKind::Main => 0,
                JavaSourceRootKind::Test => 1,
            },
        }
    })
    }
}

fn java_cache_prefix() -> [u8; JAVA_IR_HEADER_LEN] {
    let mut prefix = [0u8; JAVA_IR_HEADER_LEN];
    prefix[..8].copy_from_slice(JAVA_IR_BLOB_MAGIC);
    prefix[8..12].copy_from_slice(&JAVA_IR_CACHE_FORMAT_VER.to_le_bytes());
    prefix
}

/// Governed Java parsed payload; every DTO allocation is admitted first.
fn encode_java_parsed_admitted(
    parsed: &JavaParsedFile,
    gov: &mut crate::resource::ResourceGovernor,
) -> CacheBudgetResult<(Vec<u8>, crate::resource::AdmissionGuard)> {
    let mut bg = CacheBudget::new(gov, "java-cache-parsed-dto")?;
    let dto: JavaParsedFileDto = crate::ir_cache::BudgetFrom::budget_from(&mut bg, parsed)?;
    let encoded = bg.encode(&dto, &java_cache_prefix());
    drop(dto);
    drop(bg);
    encoded
}

/// `java_declaration_metadata`'s effective resolution fingerprint, hashed
/// through a streaming writer so the JPMS signature is never materialized.
fn java_eff_resolution_fp_hex(model: &JavaWorkspaceModel, parsed: &JavaParsedFile) -> [u8; 32] {
    struct HashWriter<'h>(&'h mut blake3::Hasher);
    impl std::fmt::Write for HashWriter<'_> {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            self.0.update(s.as_bytes());
            Ok(())
        }
    }
    let mut h = blake3::Hasher::new();
    h.update(parsed.ext.resolution_fp.as_bytes());
    h.update(b"\x00");
    h.update(parsed.root.root_id.as_bytes());
    h.update(b"\x00");
    h.update(parsed.root.module_root.as_bytes());
    h.update(&[match parsed.root.kind {
        JavaSourceRootKind::Main => 0,
        JavaSourceRootKind::Test => 1,
    }]);
    if let Some(mod_name) = model.jpms_by_root_id.get(&parsed.root.root_id) {
        match model.jpms_by_module_name.get(mod_name) {
            None => {
                h.update(mod_name.as_bytes());
            }
            Some(jm) => {
                std::fmt::write(&mut HashWriter(&mut h), format_args!("{mod_name}:{:?}", jm.readable_modules))
                    .expect("hash writer is infallible");
            }
        }
    }
    let mut out = [0u8; 32];
    hex::encode_to_slice(&h.finalize().as_bytes()[..16], &mut out).expect("16 bytes encode to 32 hex digits");
    out
}

/// Budgeted twin of the `emit_declarations` node map built during resolution.
fn java_declaration_nodes_budgeted(
    bg: &mut CacheBudget<'_>,
    model: &JavaWorkspaceModel,
    parsed: &JavaParsedFile,
) -> CacheBudgetResult<BTreeMap<String, JavaIrNodeDto>> {
    let pkg_name = parsed.ext.package_name.as_deref().unwrap_or("");
    let module_node_key = bg.concat(&[&parsed.rel_path, "::<module>#module"])?;
    let mod_display = if parsed.ext.is_module_info {
        parsed.ext.jpms_module.as_ref().map_or("module-info", |m| m.module_name.as_str())
    } else if !pkg_name.is_empty() {
        pkg_name
    } else {
        parsed.rel_path.as_str()
    };
    let eff_fp_hex = java_eff_resolution_fp_hex(model, parsed);
    let eff_resolution_fp = std::str::from_utf8(&eff_fp_hex).expect("ASCII hex");
    let sources = std::iter::once(None).chain(parsed.ext.symbols.iter().map(Some));
    let nodes = bg.tree_map(sources, |bg, symbol| {
        let symbol_key = symbol.map(|symbol| bg.concat(&symbol.key.canonical_parts())).transpose()?;
        let key = symbol_key.as_deref().unwrap_or(&module_node_key);
        let fingerprint = symbol
            .and_then(|symbol| symbol.fingerprint.as_ref())
            .map(|value| bg.fingerprint_storage(value))
            .transpose()?;
        let node = java_node_fields(parsed, key, mod_display, eff_resolution_fp, symbol, fingerprint.as_deref());
        let dto = JavaIrNodeDto {
            canonical_key: bg.string(node.canonical_key)?,
            file_path: bg.string(&parsed.rel_path)?,
            module_name: bg.string(node.module_name)?,
            container: bg.opt_string(node.container)?,
            name: bg.string(node.name)?,
            qualified_name: bg.string(node.qualified_name)?,
            kind: bg.string(node.kind)?,
            start_line: node.start_line,
            end_line: node.end_line,
            is_mod: node.identity_kind == NodeIdentityKind::Module,
            is_ord: node.identity_stability == IrIdentityStability::SnapshotOrdinalOnly,
            has_parse_error: node.has_parse_error,
            resolution_fp: bg.string(node.resolution_fp)?,
            docstring: bg.opt_string(node.docstring)?,
            ast_v2_fp: fingerprint,
        };
        let map_key = bg.string(&dto.canonical_key)?;
        let temporary = symbol_key.as_ref().map_or(0, String::len);
        drop(symbol_key);
        bg.release(temporary);
        Ok((map_key, dto))
    })?;
    let temporary = module_node_key.len();
    drop(module_node_key);
    bg.release(temporary);
    Ok(nodes)
}

fn java_unresolved_dto(bg: &mut CacheBudget<'_>, u: &UnresolvedReference) -> CacheBudgetResult<UnresolvedRefDto> {
    let kind = match u.kind {
        UnresolvedRefKind::Import => 0,
        UnresolvedRefKind::Call => 1,
        UnresolvedRefKind::Inheritance => 2,
        UnresolvedRefKind::Reference => 3,
    };
    let (rk, detail, cands) = match &u.reason {
        UnresolvedRefReason::ExternalOrMissingModule => (0, String::new(), Vec::new()),
        UnresolvedRefReason::SymbolNotFoundInModule => (1, String::new(), Vec::new()),
        UnresolvedRefReason::UnboundName => (2, String::new(), Vec::new()),
        UnresolvedRefReason::AmbiguousTarget { candidates } => (3, String::new(), bg.strings(candidates)?),
        UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } => (4, String::new(), bg.strings(candidates)?),
        UnresolvedRefReason::WildcardSourceUnavailable => (5, String::new(), Vec::new()),
        UnresolvedRefReason::UnsupportedBuildConfig { detail } => (6, bg.string(detail)?, Vec::new()),
        UnresolvedRefReason::DynamicCallee => (7, String::new(), Vec::new()),
        UnresolvedRefReason::DynamicReceiver => (8, String::new(), Vec::new()),
        UnresolvedRefReason::ParseErrorInSite => (9, String::new(), Vec::new()),
        UnresolvedRefReason::ReExportCycle => (10, String::new(), Vec::new()),
        UnresolvedRefReason::DynamicImportOrRequire => (11, String::new(), Vec::new()),
        UnresolvedRefReason::MacroOrCfgUnsupported => (12, String::new(), Vec::new()),
        UnresolvedRefReason::UnrepresentableSymbolName => (13, String::new(), Vec::new()),
    };
    Ok((
        bg.string(&u.file)?,
        bg.opt_string(u.enclosing_symbol.as_deref())?,
        u.line,
        kind,
        bg.string(&u.raw_target)?,
        rk,
        detail,
        cands,
    ))
}

/// Governed Java cache row: metadata (including the package dependency
/// group), parsed payload, declaration nodes and resolved payload are each
/// admitted before allocation.
fn encode_cache_row_admitted(
    model: &JavaWorkspaceModel,
    parsed: &JavaParsedFile,
    resolved: &JavaFileResolution<impl ResolverRows<PartitionEdge>, impl ResolverRows<UnresolvedReference>>,
    gov: &mut crate::resource::ResourceGovernor,
) -> CacheBudgetResult<crate::ir_cache::AdmittedCacheRow> {
    let summary = &resolved.summary;
    let mut meta = CacheBudget::new(gov, "java-cache-row-meta")?;
    let rel_path = meta.string(&parsed.rel_path)?;
    let content_blake3 = meta.string(&parsed.content_blake3)?;
    let body_fp = meta.string(&parsed.ext.body_fp)?;
    let file_resolution_fp = meta.string(&parsed.ext.resolution_fp)?;
    let resolution_fp = meta.string(&summary.resolution_fp)?;
    let parse_status = meta.string(&summary.capability.parse_status)?;
    let forward_file_deps = meta.tree_set(resolved.forward_file_deps.keys().map(String::as_str))?;
    let unresolved_waiter_keys = meta.tree_set(resolved.unresolved_waiters.keys().map(String::as_str))?;
    let pkg = parsed.ext.package_name.as_deref().unwrap_or("");
    let role = if parsed.ext.symbols.iter().any(|s| is_package_provider(&s.kind)) { "provider" } else { "consumer" };
    meta.admit(std::mem::size_of::<priornoesis_storage::CachedDepGroupRow>())?;
    let dep_group = priornoesis_storage::CachedDepGroupRow {
        rel_path: meta.string(&parsed.rel_path)?,
        group_kind: meta.string("java_pkg")?,
        group_key: meta.concat(&[&parsed.root.module_root, "\0", pkg])?,
        role: meta.string(role)?,
    };
    let meta_guard = meta.into_guard();
    let (parsed_payload, parsed_guard) = encode_java_parsed_admitted(parsed, gov)?;
    let mut bg = CacheBudget::new(gov, "java-cache-resolved-dto")?;
    let nodes = java_declaration_nodes_budgeted(&mut bg, model, parsed)?;
    let dto = JavaResolvedFileDto {
        rel_path: bg.string(&summary.rel_path)?,
        module_name: bg.string(&summary.module_name)?,
        content_blake3: bg.string(&summary.content_blake3)?,
        body_fp: bg.string(&summary.body_fp)?,
        resolution_fp: bg.string(&summary.resolution_fp)?,
        completeness: if summary.resolution_completeness == IrResolutionCompleteness::Complete { 0 } else { 1 },
        has_wildcard_import: summary.has_wildcard_import,
        parse_error_count: summary.parse_error_count,
        cap_language: bg.string(&summary.capability.language)?,
        cap_tier: summary.capability.analysis_tier,
        cap_parse_status: bg.string(&summary.capability.parse_status)?,
        cap_sym_res: bg.string(&summary.capability.symbol_resolution)?,
        cap_call_graph: bg.string(&summary.capability.call_graph)?,
        cap_unresolved: summary.capability.unresolved_references,
        nodes: bg.vec(nodes.into_values(), |_, node| Ok(node))?,
        edges: bg.vec(resolved.edges.iter_rows(), |bg, e| Ok((
            bg.string(&e.src)?,
            bg.string(&e.dst)?,
            e.fields().relation as u8,
            if e.fields().confidence == Confidence::Extracted { 0 } else { 1 },
            encode_prov_kind(e.fields().kind)?,
            bg.string(&e.site_file)?,
            e.site_line,
            bg.strings(&e.evidence)?,
        )))?,
        unresolved: bg.vec(resolved.unresolved.iter_rows(), java_unresolved_dto)?,
        forward_file_deps: bg.vec_counted(resolved.forward_file_deps.keys().count(), resolved.forward_file_deps.keys(), |bg, d| bg.string(d))?,
        unresolved_waiters: bg.vec_counted(resolved.unresolved_waiters.keys().count(), resolved.unresolved_waiters.keys(), |bg, w| bg.string(w))?,
    };
    let encoded = bg.encode(&dto, &java_cache_prefix());
    drop(dto);
    drop(bg);
    let (resolved_payload, resolved_guard) = encoded?;
    crate::ir_cache::AdmittedCacheRow::new(
        ExportedPartitionFile {
            rel_path,
            partition: "java",
            content_blake3,
            body_fp,
            file_resolution_fp,
            resolution_fp,
            resolution_completeness: match summary.resolution_completeness {
                IrResolutionCompleteness::Complete => "complete",
                IrResolutionCompleteness::ConservativeApproximate => "conservative_approximate",
            },
            parse_status,
            parse_error_count: parsed.ext.parse_error_count,
            has_wildcard_import: parsed.ext.has_wildcard_import,
            parsed_payload,
            resolved_payload,
            forward_file_deps,
            dep_group: Some(dep_group),
            unresolved_waiter_keys,
        },
        parsed_guard,
        resolved_guard,
        meta_guard,
    )
}

#[cfg(any(test, feature = "compact-test-support"))]
fn java_min_str_heap(s: &str) -> usize {
    if s.is_empty() { 0 } else { s.len().max(16) }
}

#[cfg(any(test, feature = "compact-test-support"))]
fn java_parsed_wire_and_working_bytes(parsed: &JavaParsedFile) -> Result<(usize, usize), IrCacheError> {
    use crate::partition_driver::{add_work, mul_work, rkyv_str_wire_lower_bound};
    const RES: &str = "java-cache-encode";
    let add = |acc: usize, n: usize| add_work(acc, n, RES);
    let mut wire = JAVA_IR_HEADER_LEN + 96;
    let mut dto_bytes = std::mem::size_of::<JavaParsedFileDto>();
    wire += rkyv_str_wire_lower_bound(&parsed.rel_path)
        + rkyv_str_wire_lower_bound(&parsed.content_blake3)
        + rkyv_str_wire_lower_bound(&parsed.ext.body_fp)
        + rkyv_str_wire_lower_bound(&parsed.ext.resolution_fp)
        + rkyv_str_wire_lower_bound(&parsed.root.root_id)
        + rkyv_str_wire_lower_bound(&parsed.root.module_root);
    if let Some(pkg) = parsed.ext.package_name.as_deref() {
        wire += rkyv_str_wire_lower_bound(pkg);
    }
    for i in &parsed.ext.imports {
        wire = add(wire, 16 + rkyv_str_wire_lower_bound(&i.raw_path)).map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
    }
    dto_bytes = add(dto_bytes, mul_work(parsed.ext.symbols.len(), std::mem::size_of::<JavaSymbolDto>(), RES).map_err(|e| IrCacheError::CapExceeded(e.to_string()))?).map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
    for s in &parsed.ext.symbols {
        let sk_len = s.key.canonical_parts().iter().map(|p| p.len()).sum::<usize>().saturating_add(8);
        wire = add(wire, 48 + sk_len.saturating_add(4) + rkyv_str_wire_lower_bound(&s.name)
            + rkyv_str_wire_lower_bound(&s.qualified_name) + rkyv_str_wire_lower_bound(&s.kind))
            .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
        dto_bytes = add(dto_bytes, sk_len.max(16) + java_min_str_heap(&s.name)
            + java_min_str_heap(&s.qualified_name) + java_min_str_heap(&s.kind)
            + s.container.as_deref().map_or(0, java_min_str_heap)
            + s.docstring.as_deref().map_or(0, java_min_str_heap))
            .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
    }
    dto_bytes = add(dto_bytes, mul_work(parsed.ext.heritage.len(), std::mem::size_of::<(String, u8, String, u32)>(), RES).map_err(|e| IrCacheError::CapExceeded(e.to_string()))?).map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
    for h in &parsed.ext.heritage {
        wire = add(wire, 16 + rkyv_str_wire_lower_bound(&h.owner_qualified_name) + rkyv_str_wire_lower_bound(&h.target_type))
            .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
        dto_bytes = add(dto_bytes, java_min_str_heap(&h.owner_qualified_name) + java_min_str_heap(&h.target_type))
            .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
    }
    dto_bytes = add(dto_bytes, mul_work(parsed.ext.type_refs.len(), std::mem::size_of::<(Option<String>, String, bool, u32)>(), RES).map_err(|e| IrCacheError::CapExceeded(e.to_string()))?).map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
    for tr in &parsed.ext.type_refs {
        wire = add(wire, 16 + rkyv_str_wire_lower_bound(&tr.type_expr))
            .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
        dto_bytes = add(dto_bytes, java_min_str_heap(&tr.type_expr)
            + tr.enclosing_symbol.as_deref().map_or(0, java_min_str_heap))
            .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
    }
    dto_bytes = add(dto_bytes, mul_work(parsed.ext.body_events.len(), std::mem::size_of::<JavaCallableBodyEventsDto>(), RES).map_err(|e| IrCacheError::CapExceeded(e.to_string()))?).map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
    for be in &parsed.ext.body_events {
        wire = add(wire, 24 + rkyv_str_wire_lower_bound(&be.enclosing_key))
            .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
        wire = add(wire, mul_work(be.events.len(), 24, RES).map_err(|e| IrCacheError::CapExceeded(e.to_string()))?)
            .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
        dto_bytes = add(dto_bytes, java_min_str_heap(&be.enclosing_key)
            + java_min_str_heap(&be.owner_type_qname)
            + mul_work(be.events.len(), std::mem::size_of::<JavaBodyEventDto>(), RES).map_err(|e| IrCacheError::CapExceeded(e.to_string()))?)
            .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
    }
    Ok((wire, dto_bytes))
}

#[cfg(any(test, feature = "compact-test-support"))]
#[allow(dead_code)]
fn encode_java_parsed_payload(
    parsed: &JavaParsedFile,
    gov: Option<&mut crate::resource::ResourceGovernor>,
) -> Result<Vec<u8>, IrCacheError> {
    encode_java_parsed_payload_guarded(parsed, gov).map(|(bytes, _)| bytes)
}

#[cfg(any(test, feature = "compact-test-support"))]
fn encode_java_parsed_payload_guarded(
    parsed: &JavaParsedFile,
    gov: Option<&mut crate::resource::ResourceGovernor>,
) -> Result<(Vec<u8>, Option<crate::resource::AdmissionGuard>), IrCacheError> {
    let max_blob = priornoesis_storage::MAX_BLOB_BYTES;
    let (wire_lb, dto_bytes) = java_parsed_wire_and_working_bytes(parsed)?;
    if wire_lb > max_blob {
        return Err(IrCacheError::CapExceeded(format!(
            "Java parsed wire lower bound {wire_lb} exceeds MAX_BLOB_BYTES {max_blob}"
        )));
    }
    let mut java_prefix = [0u8; JAVA_IR_HEADER_LEN];
    java_prefix[..8].copy_from_slice(JAVA_IR_BLOB_MAGIC);
    java_prefix[8..12].copy_from_slice(&JAVA_IR_CACHE_FORMAT_VER.to_le_bytes());
    if let Some(gov) = gov {
        let _dto_guard = gov
            .try_admit_guard(
                crate::resource::CapacityClass::TransientWorking,
                "java-cache-encode",
                "java-parsed-dto",
                dto_bytes as u64,
            )
            .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
        let parsed_dto = JavaParsedFileDto::from(parsed);
        let initial_scratch = (wire_lb / 4).clamp(64 * 1024, max_blob.max(64 * 1024));
        let (bytes, guard) = crate::ir_cache::encode_rkyv_admitted_with_prefix_guarded(
            &parsed_dto,
            &java_prefix,
            max_blob,
            wire_lb,
            initial_scratch,
            gov,
        )?;
        Ok((bytes, Some(guard)))
    } else {
        let parsed_dto = JavaParsedFileDto::from(parsed);
        let bytes = crate::ir_cache::encode_rkyv_with_prefix(&parsed_dto, &java_prefix, max_blob)?;
        Ok((bytes, None))
    }
}

#[cfg(any(test, feature = "compact-test-support"))]
fn encode_cache_row(
    parsed: &JavaParsedFile,
    resolved: &JavaResolvedFile,
    same_group_providers: Option<&BTreeSet<&str>>,
) -> Result<ExportedPartitionFile, IrCacheError> {
    let explicit_deps: BTreeSet<String> = resolved
        .forward_file_deps
        .iter()
        .filter(|dep| {
            dep.as_str() == parsed.rel_path
                || !same_group_providers.is_some_and(|peers| peers.contains(dep.as_str()))
        })
        .cloned()
        .collect();
    let dto = JavaResolvedFileDto::from_rows(
        &resolved.summary, resolved.nodes.values().map(std::sync::Arc::as_ref),
        resolved.edges.iter().map(std::sync::Arc::as_ref),
        resolved.unresolved.iter().map(std::sync::Arc::as_ref),
        explicit_deps.iter(), resolved.unresolved_waiters.iter(),
    )?;
    let (row, _p_guard, _r_guard) = encode_cache_row_dto_guarded(
        parsed, &resolved.summary, explicit_deps.iter(), resolved.unresolved_waiters.iter(), dto, None,
    )?;
    Ok(row)
}

#[cfg(test)]
fn encode_compact_cache_row(
    parsed: &JavaParsedFile, resolved: &JavaFileResolution<impl ResolverRows<PartitionEdge>, impl ResolverRows<UnresolvedReference>>,
    gov: Option<&mut crate::resource::ResourceGovernor>,
) -> Result<ExportedPartitionFile, IrCacheError> {
    let (row, _p_guard, _r_guard) = encode_compact_cache_row_guarded(parsed, resolved, gov)?;
    Ok(row)
}

#[cfg(test)]
fn encode_compact_cache_row_guarded(
    parsed: &JavaParsedFile, resolved: &JavaFileResolution<impl ResolverRows<PartitionEdge>, impl ResolverRows<UnresolvedReference>>,
    mut gov: Option<&mut crate::resource::ResourceGovernor>,
) -> Result<(ExportedPartitionFile, Option<crate::resource::AdmissionGuard>, Option<crate::resource::AdmissionGuard>), IrCacheError> {
    let dto = JavaResolvedFileDto::from_rows(
        &resolved.summary, resolved.nodes.values(),
        resolved.edges.iter_rows(), resolved.unresolved.iter_rows(),
        resolved.forward_file_deps.keys(), resolved.unresolved_waiters.keys(),
    )?;
    encode_cache_row_dto_guarded(parsed, &resolved.summary, resolved.forward_file_deps.keys(), resolved.unresolved_waiters.keys(), dto, gov.as_deref_mut())
}

#[cfg(any(test, feature = "compact-test-support"))]
fn encode_cache_row_dto_guarded<'a>(
    parsed: &JavaParsedFile,
    summary: &FileIrSummary,
    forward_file_deps: impl Iterator<Item = &'a String>,
    unresolved_waiters: impl Iterator<Item = &'a String>,
    resolved_dto: JavaResolvedFileDto,
    mut gov: Option<&mut crate::resource::ResourceGovernor>,
) -> Result<(ExportedPartitionFile, Option<crate::resource::AdmissionGuard>, Option<crate::resource::AdmissionGuard>), IrCacheError> {
    let (parsed_payload, p_guard) = encode_java_parsed_payload_guarded(parsed, gov.as_deref_mut())?;
    let mut java_prefix = [0u8; JAVA_IR_HEADER_LEN];
    java_prefix[..8].copy_from_slice(JAVA_IR_BLOB_MAGIC);
    java_prefix[8..12].copy_from_slice(&JAVA_IR_CACHE_FORMAT_VER.to_le_bytes());
    let (resolved_payload, r_guard) = if let Some(gov) = gov {
        use crate::partition_driver::{add_work, rkyv_str_wire_lower_bound};
        let mut resolved_wire = JAVA_IR_HEADER_LEN + 96
            + rkyv_str_wire_lower_bound(&summary.rel_path)
            + rkyv_str_wire_lower_bound(&summary.resolution_fp);
        for n in &resolved_dto.nodes {
            resolved_wire = add_work(
                resolved_wire,
                40 + rkyv_str_wire_lower_bound(&n.canonical_key)
                    + rkyv_str_wire_lower_bound(&n.file_path)
                    + rkyv_str_wire_lower_bound(&n.name)
                    + rkyv_str_wire_lower_bound(&n.qualified_name),
                "java-cache-encode",
            )
            .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
        }
        for e in &resolved_dto.edges {
            resolved_wire = add_work(
                resolved_wire,
                32 + rkyv_str_wire_lower_bound(&e.0) + rkyv_str_wire_lower_bound(&e.1),
                "java-cache-encode",
            )
            .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
        }
        for u in &resolved_dto.unresolved {
            resolved_wire = add_work(
                resolved_wire,
                32 + rkyv_str_wire_lower_bound(&u.0) + rkyv_str_wire_lower_bound(&u.4),
                "java-cache-encode",
            )
            .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
        }
        let max_blob = priornoesis_storage::MAX_BLOB_BYTES;
        if resolved_wire > max_blob {
            return Err(IrCacheError::CapExceeded(format!(
                "Java resolved wire lower bound {resolved_wire} exceeds MAX_BLOB_BYTES {max_blob}"
            )));
        }
        let initial_scratch = (resolved_wire / 4).clamp(64 * 1024, max_blob.max(64 * 1024));
        let (bytes, guard) = crate::ir_cache::encode_rkyv_admitted_with_prefix_guarded(
            &resolved_dto,
            &java_prefix,
            max_blob,
            resolved_wire,
            initial_scratch,
            gov,
        )?;
        (bytes, Some(guard))
    } else {
        let bytes = crate::ir_cache::encode_rkyv_with_prefix(
            &resolved_dto,
            &java_prefix,
            priornoesis_storage::MAX_BLOB_BYTES,
        )?;
        (bytes, None)
    };
    let ps_str = summary.capability.parse_status.clone();
    let comp_str = match summary.resolution_completeness {
        IrResolutionCompleteness::Complete => "complete",
        IrResolutionCompleteness::ConservativeApproximate => "conservative_approximate",
    };
    Ok((ExportedPartitionFile {
        rel_path: parsed.rel_path.clone(),
        partition: "java",
        content_blake3: parsed.content_blake3.clone(),
        body_fp: parsed.ext.body_fp.clone(),
        file_resolution_fp: parsed.ext.resolution_fp.clone(),
        resolution_fp: summary.resolution_fp.clone(),
        resolution_completeness: comp_str,
        parse_status: ps_str,
        parse_error_count: parsed.ext.parse_error_count,
        has_wildcard_import: parsed.ext.has_wildcard_import,
        parsed_payload,
        resolved_payload,
        forward_file_deps: forward_file_deps.cloned().collect(),
        dep_group: Some(java_dep_group(parsed)),
        unresolved_waiter_keys: unresolved_waiters.cloned().collect(),
    }, p_guard, r_guard))
}

mod compact_driver {
    use super::*;
    use crate::compact_ir::CompactGraphSink;
    use crate::export_index::SummaryCapacity;
    use crate::ir_cache::CacheRowVisitor;
    use crate::partition_driver::{
        add_work, admit_partition_index, admit_working_set, compact_error, declaration_file,
        DependencySink, LanguagePartitionDriver, ResolverOutputAdmission, RustBatchScratch, SourceBatch,
        SourceBatches, RESOLVER_ROW_WIDTH,
    };
    use crate::publish::PublishError;
    use crate::resource::{AdmissionGuard, CapacityClass, ResourceBudgetError, ResourceGovernor};
    use crate::workspace_ir::PartitionKind;

    pub(crate) struct JavaPartitionDriver {
        parser: Option<tree_sitter::Parser>,
        model: JavaWorkspaceModel,
        // The model takes ownership of the declaration store before resolution.
        // Its derived indexes retain a separate admission until the model drops.
        exports: FileExportSummaries<JavaParsedFile>,
        index_admission: Option<AdmissionGuard>,
        resolver_keys: usize,
        resolver_declarations: usize,
        resolver_files: usize,
        resolver_modules: usize,
    }

    impl Default for JavaPartitionDriver {
        fn default() -> Self {
            Self {
                parser: new_java_parser(),
                exports: FileExportSummaries::default(),
                model: JavaWorkspaceModel::default(),
                index_admission: None,
                resolver_keys: 0,
                resolver_declarations: 0,
                resolver_files: 0,
                resolver_modules: 0,
            }
        }
    }

    impl JavaPartitionDriver {
        fn parse(&mut self, batch: &SourceBatch<'_>, scratch: &mut RustBatchScratch) -> Result<JavaParsedFile, ResourceBudgetError> {
            let rel = &batch.entry.rel_path;
            let ext = crate::java_lang::extract_java_file_with_scratch(
                self.parser.as_mut(), rel, batch.bytes(), scratch,
            )?;
            if let Some(parser) = self.parser.as_mut() {
                parser.reset();
            }
            Ok(JavaParsedFile {
                rel_path: rel.clone(), content_blake3: hex::encode(batch.entry.content_blake3),
                ext, root: classify_java_source_root(rel),
            })
        }

        fn admit_index(&mut self, gov: &mut ResourceGovernor) -> Result<(), ResourceBudgetError> {
            const RESOURCE: &str = "java-declaration-index";
            let mut declarations = 0;
            let mut key_bytes = 0;
            let mut file_bytes = 0;
            let mut symbol_payload = 0;
            let mut modules = 0;
            let mut module_names = 0;
            let mut read_names = SummaryCapacity::default();
            let mut projected_text = SummaryCapacity::default();
            // A conservative node allowance includes the key and child slots
            // of a tree node even when the insertion only adds one string.
            const READ_NAME_ROW: usize = 12 * (std::mem::size_of::<String>() + std::mem::size_of::<usize>()) + 128;
            for (path, parsed) in self.exports.iter() {
                declarations = add_work(declarations, parsed.ext.symbols.len(), RESOURCE)?;
                key_bytes = add_work(key_bytes, declaration_bytes(&parsed.ext, RESOURCE)?, RESOURCE)?;
                file_bytes = add_work(file_bytes, add_work(path.len(), 128, RESOURCE)?, RESOURCE)?;
                symbol_payload = add_work(symbol_payload, summary_capacity(parsed)?.bytes(), RESOURCE)?;
                let package = parsed.ext.package_name.as_deref().unwrap_or_default();
                let package_prefix = add_work(package.len(), usize::from(!package.is_empty()), RESOURCE)?;
                let root = add_work(parsed.root.root_id.len(), parsed.root.module_root.len(), RESOURCE)?;
                let file_and_root = add_work(path.len(), root, RESOURCE)?;
                let file_root_package = add_work(file_and_root, package.len(), RESOURCE)?;
                for sym in &parsed.ext.symbols {
                    match sym.kind.as_str() {
                        "class" | "interface" | "enum" | "record" | "annotation" => {
                            // Two TypeEntries, an FQN index key, and a package index key.
                            for _ in 0..2 {
                                projected_text.add(file_root_package)?;
                                for part in sym.key.canonical_parts() {
                                    projected_text.add(part.len())?;
                                }
                            }
                            let fqn = add_work(package_prefix, sym.qualified_name.len(), RESOURCE)?;
                            // The original formatted FQN may grow; the two clones copy its length.
                            projected_text.add(crate::partition_driver::mul_work(4, fqn, RESOURCE)?)?;
                            projected_text.add(package.len())?;
                        }
                        "method" | "constructor" | "field" | "enum_constant" => {
                            if let Some(container) = &sym.container {
                                projected_text.add(file_root_package)?;
                                projected_text.add(path.len())?; // owner identity
                                projected_text.add(sym.name.len())?; // group key
                                projected_text.add(top_level_of_qname(container).len())?;
                                let fqn = add_work(package_prefix, container.len(), RESOURCE)?;
                                projected_text.add(crate::partition_driver::mul_work(3, fqn, RESOURCE)?)?;
                            }
                        }
                        _ => {}
                    }
                }
                for item in &parsed.ext.heritage {
                    projected_text.add(path.len())?;
                    let owner = add_work(package_prefix, item.owner_qualified_name.len(), RESOURCE)?;
                    projected_text.add(crate::partition_driver::mul_work(2, owner, RESOURCE)?)?;
                }
                if let Some(module) = &parsed.ext.jpms_module {
                    modules = add_work(modules, 1, RESOURCE)?;
                    projected_text.texts([&parsed.root.root_id, &module.module_name, path])?;
                    projected_text.text(&module.module_name)?;
                    for name in std::iter::once(&module.module_name)
                        .chain(module.requires.iter().map(|item| &item.module_name))
                    {
                        module_names = add_work(module_names, add_work(name.len(), 128, RESOURCE)?, RESOURCE)?;
                        read_names.add(READ_NAME_ROW)?;
                        read_names.text(name)?;
                    }
                }
            }
            // The symbol census covers each cloned symbol, heritage and module descriptor.
            // Projected identities are charged separately. Each JPMS read set draws from the
            // module names and requires above, including unresolved names. The active queue
            // and module order can coexist with every completed read set.
            let row = 2 * std::mem::size_of::<TypeEntry>() + std::mem::size_of::<CallableEntry>()
                + std::mem::size_of::<FieldEntry>() + std::mem::size_of::<JavaHeritageSpec>() + 256;
            self.index_admission = Some(admit_partition_index(gov, RESOURCE, &[
                (declarations, row), (1, projected_text.bytes()), (2, symbol_payload),
                (add_work(modules, 2, RESOURCE)?, read_names.bytes()),
            ])?);
            self.resolver_keys = key_bytes;
            self.resolver_declarations = symbol_payload;
            self.resolver_files = file_bytes;
            self.resolver_modules = module_names;
            Ok(())
        }

        fn admit_resolution(&self, parsed: &JavaParsedFile, source_len: usize, gov: &mut ResourceGovernor)
            -> Result<AdmissionGuard, ResourceBudgetError> {
            const RESOURCE: &str = "java-resolver-collections";
            let ext = &parsed.ext;
            let mut fanout = 0;
            let mut fanout_paths = 0;
            for import in &ext.imports {
                if import.is_wildcard && !import.is_static {
                    if let Some(types) = self.model.types_by_pkg.get(&import.raw_path) {
                        // The temporary linked-files set is scoped to one
                        // import; emitted rows retain their own reservations.
                        fanout = fanout.max(types.len());
                        let paths = types.iter().try_fold(0, |bytes, target| {
                            add_work(bytes, target.file_path.len(), RESOURCE)
                        })?;
                        fanout_paths = fanout_paths.max(paths);
                    }
                }
            }
            // Reserve a reusable query envelope for the one active callable
            // and its candidate/type traversal. Dependencies are unique paths
            // held until file emission. Actual emitted edges and diagnostics
            // own the separate output admission, including ambiguity payloads.
            admit_working_set(gov, RESOURCE, &[
                (ext.symbols.len(), RESOLVER_ROW_WIDTH),
                (4, declaration_bytes(ext, RESOURCE)?), (4, source_len),
                (2, self.resolver_declarations), (4, self.resolver_keys),
                (4, self.resolver_files), (2, self.resolver_modules),
                (fanout, RESOLVER_ROW_WIDTH), (4, fanout_paths),
            ])
        }

        fn install_groups(
            &self, sink: &mut CompactGraphSink, gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            let files = &self.model.files_by_path;
            let mut order = gov.budgeted_vec_with_capacity(
                files.len(), CapacityClass::TransientWorking, "compact-builder", "java-package-order",
            )?;
            for (path, file) in files.iter() {
                let group = (
                    file.root.module_root.as_str(), file.ext.package_name.as_deref().unwrap_or(""),
                );
                let provider = file.ext.symbols.iter().any(|s| is_package_provider(&s.kind));
                order.try_push((group, provider, sink.file_id(path).map_err(compact_error)?))?;
            }
            order.sort_unstable_by(Ord::cmp);
            let mut members = gov.budgeted_vec(
                CapacityClass::TransientWorking, "compact-builder", "java-package-members",
            )?;
            for group in order.as_slice().chunk_by(|a, b| a.0 == b.0) {
                members.clear();
                for &(_, _, id) in group {
                    members.try_push(id)?;
                }
                let ((root, package), _, _) = group[0];
                let split = group.partition_point(|(_, is_provider, _)| !*is_provider);
                let (consumers, providers) = members.as_slice().split_at(split);
                if !providers.is_empty() {
                    sink.install_java_group(root, package, providers, consumers, gov)
                        .map_err(compact_error)?;
                }
            }
            Ok(())
        }
    }

    fn declaration_bytes(ext: &JavaFileExtraction, resource: &'static str) -> Result<usize, ResourceBudgetError> {
        ext.symbols.iter().try_fold(0, |total, symbol| {
            let key = symbol.key.canonical_parts().into_iter().try_fold(0, |len, part| {
                add_work(len, part.len(), resource)
            })?;
            let with_key = add_work(total, key + std::mem::size_of::<String>(), resource)?;
            add_work(with_key, symbol.docstring.as_ref().map_or(0, String::len), resource)
        })
    }

    fn summary_capacity(parsed: &JavaParsedFile) -> Result<SummaryCapacity, ResourceBudgetError> {
        use crate::java_lang::{JavaParamSpec, JavaTypeSpec};

        fn type_payload(bytes: &mut SummaryCapacity, ty: &JavaTypeSpec) -> Result<(), ResourceBudgetError> {
            bytes.texts([&ty.normalized_source, &ty.base_raw_type])
        }

        fn param_payload(bytes: &mut SummaryCapacity, params: &Vec<JavaParamSpec>) -> Result<(), ResourceBudgetError> {
            bytes.rows(params)?;
            for param in params {
                bytes.texts(&param.name)?;
                type_payload(bytes, &param.ty)?;
            }
            Ok(())
        }

        let mut bytes = SummaryCapacity::default();
        let ext = &parsed.ext;
        bytes.texts([&parsed.rel_path, &parsed.content_blake3, &parsed.root.root_id,
            &parsed.root.module_root, &ext.rel_path, &ext.body_fp, &ext.resolution_fp])?;
        bytes.texts(&ext.package_name)?;
        bytes.rows(&ext.imports)?;
        bytes.texts(ext.imports.iter().map(|import| &import.raw_path))?;
        bytes.rows(&ext.heritage)?;
        for heritage in &ext.heritage {
            bytes.texts([&heritage.owner_qualified_name, &heritage.target_type])?;
        }
        bytes.rows(&ext.symbols)?;
        for symbol in &ext.symbols {
            bytes.key(&symbol.key)?;
            bytes.texts([&symbol.name, &symbol.qualified_name, &symbol.kind])?;
            bytes.texts(symbol.container.iter().chain(&symbol.docstring))?;
            bytes.fingerprint(&symbol.fingerprint)?;
            bytes.strings(&symbol.modifiers.annotations)?;
            bytes.rows(&symbol.type_params)?;
            for param in &symbol.type_params {
                bytes.text(&param.name)?;
                bytes.strings(&param.bounds)?;
            }
            if let Some(callable) = &symbol.callable {
                bytes.text(&callable.normalized_full_sig)?;
                param_payload(&mut bytes, &callable.params)?;
                if let Some(ty) = &callable.return_type {
                    type_payload(&mut bytes, ty)?;
                }
            }
            if let Some(ty) = &symbol.field_type {
                type_payload(&mut bytes, ty)?;
            }
            param_payload(&mut bytes, &symbol.record_components)?;
        }
        if let Some(module) = &ext.jpms_module {
            bytes.text(&module.module_name)?;
            bytes.rows(&module.requires)?;
            bytes.texts(module.requires.iter().map(|req| &req.module_name))?;
            bytes.rows(&module.exports)?;
            bytes.rows(&module.opens)?;
            for directive in module.exports.iter().chain(&module.opens) {
                bytes.text(&directive.package_name)?;
                bytes.strings(&directive.to_modules)?;
            }
            bytes.strings(&module.uses)?;
            bytes.rows(&module.provides)?;
            for (service, implementations) in &module.provides {
                bytes.text(service)?;
                bytes.strings(implementations)?;
            }
        }
        Ok(bytes)
    }

    fn insert_java_summary(
        exports: &mut FileExportSummaries<JavaParsedFile>, mut parsed: JavaParsedFile,
        gov: &mut ResourceGovernor,
    ) -> Result<(), ResourceBudgetError> {
        parsed.ext.body_events = Vec::new();
        parsed.ext.type_refs = Vec::new();
        let capacity = summary_capacity(&parsed)?;
        exports.insert(parsed, |row| std::borrow::Cow::Borrowed(row.rel_path.as_str()), capacity, gov)
    }

    pub(crate) fn resolve_cached_java_edits(
        rows: &mut Vec<HydratedPartitionFile>, batches: &SourceBatches<'_>,
        limits: priornoesis_storage::IrCacheLimits, gov: &mut ResourceGovernor,
    ) -> Result<(usize, usize), crate::ir_cache::CompactCacheLoadError> {
        use crate::dep_store::{CompactFileId, DependencyStore, FileBitSet, GenerationFileReconciliation};
        use crate::ir_cache::cache_reconcile_error;
        use std::mem::size_of;

        let previous = crate::ir_cache::rebuild_partition_rows(rows, batches, crate::workspace_ir::PartitionKind::Java);
        let mut work = SummaryCapacity::default();
        for row in &previous {
            work.add(row.rel_path.len())?;
        }
        for entry in batches.entries(PartitionKind::Java) {
            work.add(entry.rel_path.len())?;
        }
        let _plan = admit_working_set(gov, "java-cache-edit-plan", &[
            (6, work.bytes()),
            (previous.len(), size_of::<&str>() + 192),
            (batches.entries(PartitionKind::Java).count(), size_of::<HydratedPartitionFile>()
                + size_of::<(Vec<u8>, AdmissionGuard)>() + 512),
        ])?;
        let entries: Vec<_> = batches.entries(PartitionKind::Java).collect();
        let old_paths: Vec<_> = previous.iter().map(|row| row.rel_path.as_str()).collect();
        let paths: Vec<_> = entries.iter().map(|entry| entry.rel_path.as_str()).collect();
        let generation = GenerationFileReconciliation::from_sorted_canonical_paths(&old_paths, &paths, gov)
            .map_err(cache_reconcile_error)?;
        let mut reachable = FileBitSet::new(generation.shared_count(), gov)?;
        for shared in 0..generation.shared_count() {
            reachable.set(shared);
        }
        let old_id = |idx| generation.old_to_shared(CompactFileId(idx as u32)).expect("bound cached Java path");
        let new_id = |idx| generation.new_to_shared(CompactFileId(idx as u32)).expect("bound current Java path");
        let shared_path = |path: &str| paths.binary_search(&path).ok().map(new_id)
            .or_else(|| old_paths.binary_search(&path).ok().map(old_id));
        let new_index = |shared| generation.shared_to_new(shared).map(|id| id.0 as usize);
        let mut old_members = gov.budgeted_vec_with_capacity(
            previous.len(), CapacityClass::TransientWorking, "java-cache-edit-plan", "old-package-members",
        )?;
        let mut member_text = admit_working_set(gov, "java-cached-group-text", &[])?;
        let mut driver = JavaPartitionDriver::default();
        let mut before_changed = FileExportSummaries::default();
        let mut changed = BTreeSet::new();
        let mut edits = BTreeMap::new();
        let mut dirty = BTreeSet::new();
        let mut module_info_changed = false;
        let mut decoded = 0;
        for row in &previous {
            let ((parsed, _), _file_guard) =
                decode_verified_java_file_admitted(row, limits, &mut decoded, gov)?;
            let pkg = parsed.ext.package_name.as_deref().unwrap_or("");
            member_text.absorb(admit_working_set(gov, "java-cached-group-text", &[
                (1, parsed.root.module_root.len()), (1, pkg.len()),
            ])?);
            old_members.try_push(CachedJavaMember {
                root: parsed.root.module_root.clone(), package: pkg.to_owned(),
                provider: parsed.ext.symbols.iter().any(|sym| is_package_provider(&sym.kind)),
            })?;
            if let Ok(idx) = paths.binary_search(&row.rel_path.as_str()) {
                let mut digest = [0; 32];
                if hex::decode_to_slice(&row.content_blake3, &mut digest).is_ok()
                    && digest == entries[idx].content_blake3
                {
                    insert_java_summary(&mut driver.exports, parsed, gov)?;
                    continue;
                }
            } else {
                module_info_changed |= row.rel_path.ends_with("module-info.java");
                changed.insert(row.rel_path.clone());
            }
            insert_java_summary(&mut before_changed, parsed, gov)?;
        }
        for (idx, entry) in entries.into_iter().enumerate() {
            if driver.exports.get(&entry.rel_path).is_some() {
                continue;
            }
            let batch = batches.read_batch(entry, gov)?;
            let mut scratch = batch.rust_scratch(gov)?;
            let parsed = driver.parse(&batch, &mut scratch)?;
            if before_changed.get(&entry.rel_path)
                .is_none_or(|old| old.ext.resolution_fp != parsed.ext.resolution_fp)
            {
                changed.insert(entry.rel_path.clone());
            }
            module_info_changed |= entry.rel_path.ends_with("module-info.java");
            let (payload, hold) = encode_java_parsed_admitted(&parsed, gov)?;
            let (payload, hold) = crate::ir_cache::compress_admitted_cache_blob(payload, Some(hold), gov)?;
            edits.insert(idx, (payload, hold));
            dirty.insert(idx);
            insert_java_summary(&mut driver.exports, parsed, gov)?;
        }

        let before = java_cached_dependency_store(&previous, old_members.as_slice(), gov)?;
        drop(old_members);
        drop(member_text);
        let empty = DependencyStore::new_for_canonical_paths(paths.iter().copied(), gov)
            .map_err(cache_reconcile_error)?;
        let expand = |other: &DependencyStore, seeds: &BTreeSet<u32>| {
            let seeds: Vec<_> = seeds.iter().copied().collect();
            DependencyStore::expand_transitive_dependents_union(
                &before, other, &generation, &seeds, &reachable, generation.shared_count(),
            ).map_err(cache_reconcile_error)
        };
        let after = &driver.exports;
        let variants = || changed.iter().flat_map(|path| [before_changed.get(path), after.get(path)]).flatten();
        let mut surface = SummaryCapacity::default();
        let mut declarations = 0;
        for parsed in variants() {
            surface.add(summary_capacity(parsed)?.bytes())?;
            declarations = add_work(declarations, parsed.ext.symbols.len(), "java-cache-resolution-keys")?;
        }
        let _surface_hold = admit_working_set(gov, "java-cache-resolution-keys", &[
            (declarations, 512), (6, surface.bytes()),
        ])?;
        let mut seeds: BTreeSet<_> = changed.iter().filter_map(|path| shared_path(path)).collect();
        let approximate: BTreeSet<_> = changed.iter().filter(|path| {
            [before_changed.get(*path), after.get(*path)].into_iter().flatten().any(|file| {
                file.ext.has_wildcard_import || file.ext.parse_error_count > 0 || file.ext.parse_status != JavaParseStatus::Ok
            })
        }).filter_map(|path| shared_path(path)).collect();
        if module_info_changed {
            dirty.extend(0..paths.len());
        } else if !changed.is_empty() {
            let (waiters, packages, types) = affected_java_surface(variants());
            for (idx, row) in previous.iter().enumerate() {
                if let Some(parsed) = before_changed.get(&row.rel_path).or_else(|| after.get(&row.rel_path)) {
                    if parsed.ext.symbols.iter().any(|sym| is_package_provider(&sym.kind)
                        && types.contains(&fqn_for_type(parsed.ext.package_name.as_deref(), &sym.qualified_name)))
                    {
                        let shared = old_id(idx);
                        seeds.insert(shared);
                        dirty.extend(new_index(shared));
                    }
                }
                if row.expected_waiter_keys.iter().any(|key| waiters.contains(key)) {
                    dirty.extend(new_index(old_id(idx)));
                }
            }
            for (idx, &path) in paths.iter().enumerate() {
                let parsed = after.get(path).expect("current Java declaration retained");
                let pkg = parsed.ext.package_name.as_deref().unwrap_or("");
                if parsed.ext.has_wildcard_import
                    || packages.contains(&(parsed.root.module_root.clone(), pkg.to_owned()))
                {
                    dirty.insert(idx);
                }
            }
            dirty.extend(expand(&empty, &seeds)?.iter().filter_map(|&id| new_index(id)));
        }
        drop(empty);
        drop(before_changed);
        drop(old_paths);
        driver.admit_index(gov)?;
        driver.model = JavaWorkspaceModel::from_declarations(std::mem::take(&mut driver.exports), Some(gov))?;
        driver.model.supertypes_memo.borrow_mut().set_budget(gov);
        let parsed_count = edits.len();
        let mut previous = previous.into_iter().peekable();
        for (idx, &path) in paths.iter().enumerate() {
            while previous.peek().is_some_and(|row| row.rel_path.as_str() < path) {
                previous.next();
            }
            let mut old = previous.next_if(|row| row.rel_path == path);
            if let Some(row) = old.take_if(|_| !dirty.contains(&idx)) {
                rows.push(row);
                continue;
            }
            let edit = edits.remove(&idx);
            let (parsed, payload_len, _parsed_guard) = if let Some((payload, _hold)) = edit.as_ref() {
                let parsed_bytes = crate::ir_cache::admit_stored_payload(
                    payload,
                    priornoesis_storage::IrCacheLimits {
                        max_blob_bytes: usize::MAX,
                        max_total_hydrated_bytes: limits.max_total_hydrated_bytes.max(
                            crate::ir_cache::stored_uncompressed_len(payload),
                        ),
                        ..limits
                    },
                    gov,
                )?;
                let max_total = limits.max_total_hydrated_bytes.max(parsed_bytes.len());
                let (parsed, decode) = decode_java_parsed_admitted(
                    &parsed_bytes, usize::MAX, max_total, &mut 0, path, gov, true,
                )?;
                (parsed, parsed_bytes.len(), decode)
            } else {
                let row = old.as_ref().expect("dirty Java path has a parsed V2 payload");
                let parsed_bytes = row.parsed_payload_admitted(limits, gov)?;
                let max_total = limits.max_total_hydrated_bytes.max(parsed_bytes.len());
                let (parsed, decode) = decode_java_parsed_admitted(
                    &parsed_bytes, limits.max_blob_bytes, max_total, &mut 0, path, gov, false,
                )?;
                (parsed, parsed_bytes.len(), decode)
            };
            let _query = driver.admit_resolution(&parsed, payload_len, gov)?;
            let mut output = ResolverOutputAdmission::new(gov)?;
            let result = resolve_java_file_with_groups::<CompactResolverRows<_>, CompactResolverRows<_>>(
                &driver.model, &parsed, true, false, Some(&mut output),
            )?;
            rows.push(encode_cache_row_admitted(&driver.model, &parsed, &result, gov)?.into_hydrated(gov)?);
        }

        if !approximate.is_empty() {
            let member_envelope = admit_working_set(gov, "java-cache-p1-members", &[
                (1, work.bytes()), (rows.len(), size_of::<CachedJavaMember>() + 128),
            ])?;
            let members: Vec<_> = driver.model.files_by_path.iter().map(|(_, file)| file).map(|file| CachedJavaMember {
                root: file.root.module_root.clone(), package: file.ext.package_name.clone().unwrap_or_default(),
                provider: file.ext.symbols.iter().any(|sym| is_package_provider(&sym.kind)),
            }).collect();
            let current = java_cached_dependency_store(rows, &members, gov)?;
            if expand(&current, &approximate)?.iter().filter_map(|&shared| new_index(shared))
                .any(|idx| !dirty.contains(&idx))
            {
                return Err(IrCacheError::Integrity("Java cache invalidation closure was incomplete".into()).into());
            }
            drop(members);
            drop(member_envelope);
        }
        Ok((parsed_count, dirty.len()))
    }

    impl LanguagePartitionDriver for JavaPartitionDriver {
        fn kind(&self) -> PartitionKind {
            PartitionKind::Java
        }

        fn extract_batch(
            &mut self, batch: &SourceBatch<'_>, _: &mut CompactGraphSink, gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            let mut scratch = batch.rust_scratch(gov)?;
            let parsed = self.parse(batch, &mut scratch)?;
            insert_java_summary(&mut self.exports, parsed, gov)?;
            Ok(())
        }

        fn extract_partition(
            &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink,
            gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            batches.process(self.kind(), gov, |batch, gov| self.extract_batch(batch, sink, gov))?;
            self.admit_index(gov)?;
            self.model = JavaWorkspaceModel::from_declarations(std::mem::take(&mut self.exports), Some(gov))?;
            self.model.supertypes_memo.borrow_mut().set_budget(gov);
            for (_, parsed) in self.model.files_by_path.iter() {
                let _declarations = admit_working_set(gov, "java-declaration-lowering", &[
                    (parsed.ext.symbols.len(), RESOLVER_ROW_WIDTH),
                    (4, declaration_bytes(&parsed.ext, "java-declaration-lowering")?),
                    (2, self.resolver_modules),
                ])?;
                let (_, module, fp) = java_declaration_metadata(&self.model, parsed);
                let summary = declaration_file(&parsed.rel_path, &module, &parsed.ext.body_fp);
                let file = sink.emit_file(&summary, gov).map_err(compact_error)?;
                crate::partition_driver::visit_keyed_declarations(
                    &parsed.rel_path, &parsed.ext.symbols, |symbol| &symbol.key, gov,
                    |key, symbol, gov| {
                        let fingerprint = symbol.and_then(|symbol| symbol.fingerprint.as_ref())
                            .map(|value| value.as_storage_string());
                        let fields = java_node_fields(parsed, key, &module, &fp, symbol, fingerprint.as_deref());
                        sink.emit_node_fields(file, key, fields, gov).map_err(compact_error)
                    },
                )?;
            }
            // Docstrings were emitted with the pass-one nodes and are not used by resolution.
            for parsed in self.model.files_by_path.values_mut() {
                for symbol in &mut parsed.ext.symbols {
                    symbol.docstring = None;
                }
            }
            Ok(())
        }

        fn resolve_partition(
            &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink,
            deps: &mut DependencySink, gov: &mut ResourceGovernor,
            mut cache_rows: Option<CacheRowVisitor<'_>>,
        ) -> Result<(), PublishError> {
            self.install_groups(sink, gov)?;
            let kind = self.kind();
            batches.process(kind, gov, |batch, gov| {
                let mut scratch = batch.rust_scratch(gov)?;
                let parsed = self.parse(batch, &mut scratch)?;
                let _resolution = self.admit_resolution(&parsed, batch.bytes().len(), gov)?;
                let mut output = ResolverOutputAdmission::new(gov)?;
                let resolved = resolve_java_file_with_groups::<CompactResolverRows<_>, CompactResolverRows<_>>(
                    &self.model, &parsed, true, false, Some(&mut output),
                )?;
                sink.update_file(&resolved.summary, gov).map_err(compact_error)?;
                for edge in resolved.edges.iter_rows() {
                    sink.emit_partition_edge(edge, gov).map_err(compact_error)?;
                }
                for unresolved in resolved.unresolved.iter_rows() {
                    sink.emit_unresolved(unresolved, gov).map_err(compact_error)?;
                }
                deps.emit(
                    sink, kind, &parsed.rel_path, resolved.forward_file_deps.keys().map(String::as_str),
                    resolved.unresolved_waiters.keys().map(String::as_str), false, gov,
                )?;
                if let Some(capture) = cache_rows.as_deref_mut() {
                    let row = encode_cache_row_admitted(&self.model, &parsed, &resolved, gov);
                    if !crate::ir_cache::deliver_cache_row(capture, row)? {
                        cache_rows = None;
                    }
                }
                Ok(())
            })?;
            self.model = JavaWorkspaceModel::default();
            self.exports = FileExportSummaries::default();
            self.index_admission = None;
            Ok(())
        }
    }
}

#[derive(Debug)]
struct CachedJavaMember {
    root: String,
    package: String,
    provider: bool,
}

pub(crate) struct CachedJavaGroups {
    files: crate::resource::BudgetedVec<CachedJavaMember>,
    _text: crate::resource::AdmissionGuard,
}

pub(crate) fn emit_cached_java_nodes(
    rows: &[HydratedPartitionFile], limits: priornoesis_storage::IrCacheLimits,
    sink: &mut crate::compact_ir::CompactGraphSink, gov: &mut crate::resource::ResourceGovernor,
) -> Result<CachedJavaGroups, crate::ir_cache::CompactCacheLoadError> {
    use crate::partition_driver::{add_work, compact_error};
    use crate::resource::CapacityClass::TransientWorking;
    const PHASE: &str = "java-cached-groups";
    const PAYLOAD: &str = "group-metadata";
    let mut files = gov.budgeted_vec_with_capacity(rows.len(), TransientWorking, PHASE, PAYLOAD)?;
    let mut text = gov.try_admit_guard(TransientWorking, PHASE, PAYLOAD, 0)?;
    let mut decoded = 0;
    for row in rows {
        let ((parsed, resolved), _file_guard) =
            decode_verified_java_file_admitted(row, limits, &mut decoded, gov)?;
        let file = sink.emit_file(&resolved.summary, gov).map_err(compact_error)?;
        for (key, node) in &resolved.nodes {
            sink.emit_node_fields(file, key, node.compact_fields(), gov).map_err(compact_error)?;
        }
        let member = CachedJavaMember {
            root: parsed.root.module_root,
            package: parsed.ext.package_name.unwrap_or_default(),
            provider: parsed.ext.symbols.iter().any(|symbol| is_package_provider(&symbol.kind)),
        };
        let bytes = add_work(member.root.capacity(), member.package.capacity(), PAYLOAD)?;
        text.absorb(gov.try_admit_guard(TransientWorking, PHASE, PAYLOAD, bytes as u64)?);
        files.try_push(member)?;
    }
    Ok(CachedJavaGroups { files, _text: text })
}

fn install_cached_java_groups(
    rows: &[HydratedPartitionFile], files: &[CachedJavaMember],
    sink: &mut crate::compact_ir::CompactGraphSink, gov: &mut crate::resource::ResourceGovernor,
) -> Result<crate::resource::BudgetedVec<Option<usize>>, crate::ir_cache::CompactCacheLoadError> {
    use crate::partition_driver::compact_error;
    use crate::resource::CapacityClass::TransientWorking;
    const PHASE: &str = "java-cached-groups";

    let mut order = gov.budgeted_vec_with_capacity(rows.len(), TransientWorking, PHASE, "group-order")?;
    for (index, file) in files.iter().enumerate() {
        order.try_push((file.root.as_str(), file.package.as_str(), file.provider, index))?;
    }
    order.sort_unstable_by(Ord::cmp);
    let mut membership = gov.budgeted_vec_with_capacity(rows.len(), TransientWorking, PHASE, "group-memberships")?;
    membership.try_resize(rows.len(), None::<usize>)?;
    let mut ids = gov.budgeted_vec::<crate::dep_store::CompactFileId>(TransientWorking, PHASE, "group-file-ids")?;
    for (group_index, group) in order.as_slice().chunk_by(|a, b| (a.0, a.1) == (b.0, b.1)).enumerate() {
        let split = group.partition_point(|entry| !entry.2);
        let providers = &group[split..];
        let (root, package, _, _) = group[0];
        if providers.is_empty() || !group.iter().all(|entry| {
            rows[entry.3].expected_dep_group.as_ref().is_some_and(|grp| {
                grp.group_kind == "java_pkg"
                    && grp.group_key.split_once('\0') == Some((root, package))
                    && grp.role == if entry.2 { "provider" } else { "consumer" }
            })
        }) {
            continue;
        }
        ids.clear();
        for entry in group {
            ids.try_push(sink.file_id(&rows[entry.3].rel_path).map_err(compact_error)?)?;
            membership.as_mut_slice()[entry.3] = Some(group_index);
        }
        let (consumers, providers) = ids.as_slice().split_at(split);
        sink.install_java_group(root, package, providers, consumers, gov).map_err(compact_error)?;
    }

    Ok(membership)
}

fn java_cached_explicit_targets<'a>(
    rows: &'a [HydratedPartitionFile], files: &'a [CachedJavaMember], membership: &'a [Option<usize>],
    index: usize, targets: &'a BTreeSet<String>,
) -> impl Iterator<Item = &'a str> + 'a {
    targets.iter().map(String::as_str).filter(move |target| {
        let Some(group) = membership[index] else { return true };
        let Ok(peer) = rows.binary_search_by(|row| row.rel_path.as_str().cmp(target)) else { return true };
        !files[peer].provider || membership[peer] != Some(group) || index == peer
    })
}

fn java_cached_dependency_store(
    rows: &[HydratedPartitionFile], members: &[CachedJavaMember],
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<crate::dep_store::DependencyStore, crate::ir_cache::CompactCacheLoadError> {
    use crate::compact_ir::CompactGraphSink;
    use crate::partition_driver::{compact_error, declaration_file, DependencySink};
    use crate::workspace_ir::PartitionKind;
    let mut sink = CompactGraphSink::new(gov).map_err(compact_error)?;
    for row in rows {
        sink.emit_file(&declaration_file(&row.rel_path, "", &row.content_blake3), gov).map_err(compact_error)?;
    }
    sink.finalize_nodes(gov).map_err(compact_error)?;
    let membership = install_cached_java_groups(rows, members, &mut sink, gov)?;
    let mut deps = DependencySink::new(gov)?;
    for (index, row) in rows.iter().enumerate() {
        let targets = java_cached_explicit_targets(rows, members, membership.as_slice(), index, &row.expected_file_deps);
        deps.emit(&mut sink, PartitionKind::Java, &row.rel_path, targets, std::iter::empty(), false, gov)?;
    }
    Ok(deps.finish(sink)?.dependencies)
}

pub(crate) fn emit_cached_java_relationships(
    rows: &[HydratedPartitionFile], groups: CachedJavaGroups, limits: priornoesis_storage::IrCacheLimits,
    sink: &mut crate::compact_ir::CompactGraphSink, deps: &mut crate::partition_driver::DependencySink,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<(), crate::ir_cache::CompactCacheLoadError> {
    use crate::partition_driver::compact_error;
    use crate::workspace_ir::PartitionKind;

    let files = groups.files.as_slice();
    let membership = install_cached_java_groups(rows, files, sink, gov)?;
    let mut decoded = 0;
    for (index, row) in rows.iter().enumerate() {
        let (resolved, _resolved_guard) = {
            let resolved_bytes = row.resolved_payload_admitted(limits, gov)?;
            decode_java_resolved_admitted(
                &resolved_bytes, limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut decoded, &row.rel_path, gov,
            )?
        };
        for edge in &resolved.edges {
            sink.emit_partition_edge(edge, gov).map_err(compact_error)?;
        }
        for reference in &resolved.unresolved {
            sink.emit_unresolved(reference, gov).map_err(compact_error)?;
        }
        let targets = java_cached_explicit_targets(rows, files, membership.as_slice(), index, &resolved.forward_file_deps);
        deps.emit(sink, PartitionKind::Java, &row.rel_path, targets,
            resolved.unresolved_waiters.iter().map(String::as_str), false, gov)?;
    }
    Ok(())
}

#[cfg(all(test, feature = "compact-test-support"))]
#[test]
fn s3d_java_v2_cache_restores_package_dependencies_as_groups() {
    use crate::compact_ir::CompactGraphSink;
    use crate::partition_driver::DependencySink;
    use crate::resource::{ResourceBudgetConfig, ResourceGovernor};

    let sources = BTreeMap::from([
        ("src/main/java/p/A.java".to_owned(), b"package p; class A { int evaluate() { return new B().value(); } }".to_vec()),
        ("src/main/java/p/B.java".to_owned(), b"package p; class B { int value() { return 4; } }".to_vec()),
    ]);
    let baseline = JavaGraphBuilder::build_full_from_map(&sources).unwrap();
    let rows: Vec<_> = baseline.export_cache_entries().unwrap().into_iter()
        .map(ExportedPartitionFile::into_hydrated).collect();
    let mut governor = ResourceGovernor::new(ResourceBudgetConfig::default());
    let limits = priornoesis_storage::IrCacheLimits::default();
    let mut sink = CompactGraphSink::new(&mut governor).unwrap();
    let groups = emit_cached_java_nodes(&rows, limits, &mut sink, &mut governor).unwrap();
    sink.finalize_nodes(&governor).unwrap();
    let a = sink.file_id("src/main/java/p/A.java").unwrap();
    let b = sink.file_id("src/main/java/p/B.java").unwrap();
    let mut deps = DependencySink::new(&governor).unwrap();
    emit_cached_java_relationships(&rows, groups, limits, &mut sink, &mut deps, &mut governor).unwrap();
    let compact = deps.finish(sink).unwrap();
    assert!(compact.dependencies.logical_forward_contains(a, b));
    assert!(compact.dependencies.logical_forward_contains(b, a));
    assert!(compact.dependencies.explicit_forward_deps(a).is_empty());
    assert!(compact.dependencies.explicit_forward_deps(b).is_empty());
    let legacy = crate::workspace_ir::WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &sources, &BTreeMap::new(),
    ).unwrap();
    assert_eq!(&compact.to_legacy_graph_ir_for_test().unwrap(), legacy.graph());
    drop(compact);
    assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
}

pub(crate) use compact_driver::{resolve_cached_java_edits, JavaPartitionDriver};

#[cfg(all(test, feature = "compact-test-support"))]
mod s4_hydration_decode_tests {
    use super::*;
    use crate::ir_cache::decode_admission_controls::{covered, covered_and_denied, rows};

    #[test]
    fn s4_hydration_java_decode_admission_covers_parsed_and_resolved_heavy_rows() {
        let limits = priornoesis_storage::IrCacheLimits::default();
        for (calls, decls) in [(0usize, 0usize), (25, 0), (40, 30), (3_500, 0), (7_000, 0), (0, 2_000), (3_500, 2_000)] {
            let body: String = (0..calls).map(|i| format!("        missingTarget{i:05}(x + {});\n", i % 7)).collect();
            let defs: String = (0..decls).map(|i| format!("    public java.util.List<String> declared{i:05}(int a, String... b) {{ return null; }}\n")).collect();
            let mut srcs = BTreeMap::new();
            srcs.insert("src/main/java/app/Heavy.java".to_string(), format!("package app;\n\nimport app.tiny.Tiny;\n\npublic class Heavy {{\n{defs}    public void heavyEntry(int x) {{\n        Tiny.value();\n{body}    }}\n}}\n").into_bytes());
            srcs.insert("src/main/java/app/tiny/Tiny.java".to_string(), b"package app.tiny;\n\npublic class Tiny { public static int value() { return 1; } }\n".to_vec());
            let rows = rows(JavaGraphBuilder::build_full_from_map(&srcs).unwrap().export_cache_entries().unwrap());
            for row in &rows {
                let label = format!("java calls={calls} decls={decls} {}", row.rel_path);
                covered_and_denied(&format!("{label} parsed"), |gov| {
                    decode_java_parsed_admitted(&row.parsed_payload, limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut 0, &row.rel_path, gov, false)
                });
                covered_and_denied(&format!("{label} resolved"), |gov| {
                    decode_java_resolved_admitted(&row.resolved_payload, limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut 0, &row.rel_path, gov)
                });
                covered_and_denied(&format!("{label} file"), |gov| decode_verified_java_file_admitted(row, limits, &mut 0, gov));
                let source = covered(&format!("{label} edit source"), None, |gov| {
                    decode_java_parsed_admitted(&row.parsed_payload, usize::MAX, usize::MAX, &mut 0, &row.rel_path, gov, true)
                }).unwrap();
                let denied = covered(&format!("{label} edit source tight"), Some(source.peak_transient - 1), |gov| {
                    decode_java_parsed_admitted(&row.parsed_payload, usize::MAX, usize::MAX, &mut 0, &row.rel_path, gov, true)
                });
                assert!(matches!(denied, Err(crate::ir_cache::CompactCacheLoadError::Resource(crate::resource::ResourceBudgetError::WorkingBudgetExceeded { .. }))),
                    "{label}: source decode denial is a genuine budget failure, got {denied:?}");
            }
        }
    }
}
