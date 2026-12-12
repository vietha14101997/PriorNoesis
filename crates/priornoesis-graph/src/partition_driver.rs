//! Bounded source reads shared by the incremental language migration.
use crate::arena::StringId;
use crate::compact_ir::{CompactGraphSink, CompactGraphStore, CompactIrError};
use crate::dep_store::CompactFileId;
use crate::publish::PublishError;
use crate::resource::{AdmissionGuard, BudgetedVec, CapacityClass, ResourceBudgetError, ResourceGovernor};
use crate::scanner::{InventorySourceReader, WorktreeInventory, WorktreeInventoryEntry};
use crate::workspace_ir::{workspace_waiter_key, PartitionKind};

const PHASE: &str = "compact-builder";

pub(crate) fn compact_error(error: CompactIrError) -> PublishError {
    match error {
        CompactIrError::Resource(error) => error.into(),
        other => std::io::Error::new(std::io::ErrorKind::InvalidData, other).into(),
    }
}

/// One source file is a batch. Keeping a single live input also bounds the
/// overlap between tree-sitter's heap and the declaration/graph stores.
pub(crate) struct SourceBatch<'a> {
    pub(crate) entry: &'a WorktreeInventoryEntry,
    bytes: BudgetedVec<u8>,
}

impl SourceBatch<'_> {
    pub(crate) fn bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    #[cfg(any(feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
    pub(crate) fn rust_scratch(&self, governor: &mut ResourceGovernor) -> Result<RustBatchScratch, ResourceBudgetError> {
        let path_bytes = self.entry.rel_path.len();
        let metadata = admit_working_set(governor, "parser-metadata", &[
            (path_bytes, 8 + std::mem::size_of::<&str>()), (1, 4096),
        ])?;
        Ok(RustBatchScratch { governor: governor.clone(), path_bytes, _metadata: metadata, syntax: None })
    }
}

/// Estimates the Rust-owned work of one file. Source buffers have a separate
/// exact lease and the native parser is covered by the batch tripwire.
#[cfg(any(feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
pub(crate) struct RustBatchScratch {
    governor: ResourceGovernor,
    path_bytes: usize,
    _metadata: AdmissionGuard,
    syntax: Option<AdmissionGuard>,
}

#[cfg(any(feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
impl RustBatchScratch {
    /// Match owned extraction payloads to their source. Statement, declaration,
    /// and block envelopes are borrowed or hashed with fixed scratch. The
    /// language identifies composite operands whose text is materialized.
    pub(crate) fn admit_syntax(
        &mut self,
        root: tree_sitter::Node<'_>,
        extraction_rows: impl Fn(tree_sitter::Node<'_>) -> usize,
        copies_text: impl Fn(&str) -> bool,
    ) -> Result<(), ResourceBudgetError> {
        const RESOURCE: &str = "parser-collections";

        fn name_bytes(node: tree_sitter::Node<'_>) -> usize {
            node.child_by_field_name("name")
                .map_or(0, |name| name.end_byte() - name.start_byte())
        }

        let mut cursor = root.walk();
        let mut sites = 0;
        let mut row_bytes = 0;
        let mut copied_operands = 0;
        let mut ancestor_names = 0;
        let mut qualified_prefixes = 0;
        let mut max_depth = 0;
        loop {
            let node = cursor.node();
            if node.is_named() {
                sites = add_work(sites, 1, RESOURCE)?;
                row_bytes = add_work(row_bytes, extraction_rows(node), RESOURCE)?;
                max_depth = max_depth.max(cursor.depth() as usize);
                qualified_prefixes = add_work(qualified_prefixes, ancestor_names, RESOURCE)?;
                if node.child_count() > 0 && copies_text(node.kind()) {
                    copied_operands = add_work(copied_operands, node.end_byte() - node.start_byte(), RESOURCE)?;
                }
            }
            if cursor.goto_first_child() {
                ancestor_names = add_work(ancestor_names, name_bytes(node), RESOURCE)?;
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    // A source-sized slice covers tokens, separators and comments
                    // once. Composite copied operands (including nested receivers)
                    // and repeated qualified-name text have separate terms.
                    let raw_text = add_work(root.end_byte() - root.start_byte(), copied_operands, RESOURCE)?;
                    self.syntax = Some(admit_working_set(&mut self.governor, RESOURCE, &[
                        // Tree-walk rows are distinct from syntax-owned results.
                        (sites, 2 * std::mem::size_of::<tree_sitter::Node<'_>>()),
                        // Extraction and lowering can interleave temporary and
                        // retained rows, including replacement vector capacity.
                        (4, row_bytes),
                        // Path and qualified text are copied into canonical and display keys.
                        (sites, mul_work(4, self.path_bytes, RESOURCE)?),
                        (4, qualified_prefixes),
                        // Raw, normalized, rendered, and lowered text with capacity growth.
                        (8, raw_text),
                        (max_depth, 4 * std::mem::size_of::<tree_sitter::Node<'_>>()),
                        (2, crate::ast_v2::BOUNDED_HASH_BUF_CAP),
                    ])?);
                    return Ok(());
                }
                ancestor_names -= name_bytes(cursor.node());
            }
        }
    }
}

pub(crate) fn add_work(left: usize, right: usize, resource: &'static str) -> Result<usize, ResourceBudgetError> {
    left.checked_add(right).ok_or(ResourceBudgetError::CapacityArithmeticOverflow { phase: PHASE, resource })
}

pub(crate) fn mul_work(left: usize, right: usize, resource: &'static str) -> Result<usize, ResourceBudgetError> {
    left.checked_mul(right).ok_or(ResourceBudgetError::CapacityArithmeticOverflow { phase: PHASE, resource })
}

pub(crate) fn admit_working_set(
    governor: &mut ResourceGovernor, resource: &'static str, terms: &[(usize, usize)],
) -> Result<AdmissionGuard, ResourceBudgetError> {
    let bytes = estimate_work(terms, resource)?;
    governor.try_admit_guard(CapacityClass::TransientWorking, PHASE, resource, bytes as u64)
}

pub(crate) fn admit_partition_index(
    governor: &mut ResourceGovernor, resource: &'static str, terms: &[(usize, usize)],
) -> Result<AdmissionGuard, ResourceBudgetError> {
    let bytes = estimate_work(terms, resource)?;
    governor.try_admit_guard(CapacityClass::PersistentGraph, PHASE, resource, bytes as u64)
}

fn estimate_work(terms: &[(usize, usize)], resource: &'static str) -> Result<usize, ResourceBudgetError> {
    terms.iter().try_fold(0usize, |bytes, &(count, width)| {
        add_work(bytes, mul_work(count, width, resource)?, resource)
    })
}

/// Row allowance for file-local resolver output, including B-tree nodes or
/// simultaneous old and new vector buffers. Owned key text is counted separately.
pub(crate) const RESOLVER_ROW_WIDTH: usize = 2 * (std::mem::size_of::<crate::ir::IrEdge>()
    + std::mem::size_of::<crate::ir::UnresolvedReference>()) + 256;

/// A query's scratch admission covers the result it is constructing. Charge
/// the rows transferred out of that scratch before starting the next query.
#[cfg(any(feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
pub(crate) struct ResolverOutputAdmission {
    governor: ResourceGovernor,
    retained: AdmissionGuard,
    #[cfg(any(feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
    edge_count: usize,
    #[cfg(any(feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
    unresolved_count: usize,
}

#[cfg(any(feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
impl ResolverOutputAdmission {
    pub(crate) fn new(governor: &mut ResourceGovernor) -> Result<Self, ResourceBudgetError> {
        let retained = admit_working_set(governor, "resolver-output", &[])?;
        Ok(Self {
            governor: governor.clone(),
            retained,
            #[cfg(any(feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
            edge_count: 0,
            #[cfg(any(feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
            unresolved_count: 0,
        })
    }

    #[cfg(feature = "lang-java")]
    pub(crate) fn insert<T: Ord + ResolvedRow>(
        admission: &mut Option<&mut Self>,
        rows: &mut std::collections::BTreeSet<T>,
        row: T,
    ) -> Result<(), ResourceBudgetError> {
        // Only new rows need retained capacity. The current query already has
        // its own envelope, including a duplicate result about to be discarded.
        if let Some(admission) = admission {
            if rows.contains(&row) {
                return Ok(());
            }
            admission.retain(row.working_bytes()?)?;
        }
        rows.insert(row);
        Ok(())
    }

    #[cfg(any(feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
    pub(crate) fn record_step(
        admission: &mut Option<&mut Self>,
        edges: &[crate::ir::IrEdge],
        unresolved: &[crate::ir::UnresolvedReference],
    ) -> Result<(), ResourceBudgetError> {
        if let Some(admission) = admission {
            const RESOURCE: &str = "resolver-output";
            let mut bytes = 0;
            for row in &edges[admission.edge_count..] {
                bytes = add_work(bytes, row.working_bytes()?, RESOURCE)?;
            }
            for row in &unresolved[admission.unresolved_count..] {
                bytes = add_work(bytes, row.working_bytes()?, RESOURCE)?;
            }
            admission.retain(bytes)?;
            admission.edge_count = edges.len();
            admission.unresolved_count = unresolved.len();
        }
        Ok(())
    }

    #[cfg(any(feature = "lang-c", feature = "lang-cpp"))]
    pub(crate) fn admit_query(
        &mut self, resource: &'static str, terms: &[(usize, usize)],
    ) -> Result<AdmissionGuard, ResourceBudgetError> {
        admit_working_set(&mut self.governor, resource, terms)
    }

    #[cfg(feature = "lang-java")]
    pub(crate) fn admit_context(
        &mut self, terms: &[(usize, usize)],
    ) -> Result<AdmissionGuard, ResourceBudgetError> {
        admit_working_set(&mut self.governor, "java-enclosing-context", terms)
    }

    fn retain(&mut self, bytes: usize) -> Result<(), ResourceBudgetError> {
        if bytes != 0 {
            self.retained.absorb(admit_working_set(&mut self.governor, "resolver-output", &[(1, bytes)])?);
        }
        Ok(())
    }
}

#[cfg(any(feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
pub(crate) trait ResolvedRow {
    fn working_bytes(&self) -> Result<usize, ResourceBudgetError>;
}

#[cfg(any(feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
fn resolution_text<'a>(
    vector: &'a Vec<String>, scalars: impl Iterator<Item = &'a String>, resource: &'static str,
) -> Result<usize, ResourceBudgetError> {
    let rows = mul_work(vector.capacity(), std::mem::size_of::<String>(), resource)?;
    vector.iter().chain(scalars).try_fold(rows, |bytes, value| {
        add_work(bytes, value.capacity(), resource)
    })
}

#[cfg(any(feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
impl ResolvedRow for crate::ir::IrEdge {
    fn working_bytes(&self) -> Result<usize, ResourceBudgetError> {
        const RESOURCE: &str = "resolver-output";
        let strings = resolution_text(&self.provenance.evidence,
            [&self.src, &self.dst, &self.provenance.site_file].into_iter(), RESOURCE)?;
        add_work(RESOLVER_ROW_WIDTH, strings, RESOURCE)
    }
}

#[cfg(any(feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
impl ResolvedRow for crate::ir::UnresolvedReference {
    fn working_bytes(&self) -> Result<usize, ResourceBudgetError> {
        use crate::ir::UnresolvedRefReason;
        const RESOURCE: &str = "resolver-output";
        let mut bytes = add_work(RESOLVER_ROW_WIDTH, self.file.capacity(), RESOURCE)?;
        bytes = add_work(bytes, self.raw_target.capacity(), RESOURCE)?;
        if let Some(symbol) = &self.enclosing_symbol {
            bytes = add_work(bytes, symbol.capacity(), RESOURCE)?;
        }
        match &self.reason {
            UnresolvedRefReason::AmbiguousTarget { candidates }
            | UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } => {
                bytes = add_work(bytes, resolution_text(candidates, std::iter::empty(), RESOURCE)?, RESOURCE)?;
            }
            UnresolvedRefReason::UnsupportedBuildConfig { detail } => {
                bytes = add_work(bytes, detail.capacity(), RESOURCE)?;
            }
            _ => {}
        }
        Ok(bytes)
    }
}

#[cfg(all(test, any(feature = "lang-kotlin", feature = "lang-swift")))]
#[test]
fn resolver_output_keeps_prior_query_evidence_admitted() {
    use crate::ir::{EdgeProvenanceKind, IrEdge};
    use crate::RelationKind;
    use crate::resource::ResourceBudgetConfig;

    let mut governor = ResourceGovernor::new(ResourceBudgetConfig {
        max_working_buffer_bytes: 4096,
        ..ResourceBudgetConfig::default()
    });
    let edge = || IrEdge::new("source", "target", RelationKind::Calls,
        EdgeProvenanceKind::LexicalDirectCall, "file", 1, vec!["x".repeat(2048)]);
    let mut edges = vec![edge()];
    let mut output = ResolverOutputAdmission::new(&mut governor).unwrap();
    ResolverOutputAdmission::record_step(&mut Some(&mut output), &edges, &[]).unwrap();
    let retained = governor.ledger_snapshot().transient_working_bytes;
    assert!(retained >= 2048);
    edges.push(edge());
    assert!(matches!(
        ResolverOutputAdmission::record_step(&mut Some(&mut output), &edges, &[]),
        Err(ResourceBudgetError::WorkingBudgetExceeded { resource: "resolver-output", accounted_bytes, .. })
            if accounted_bytes == retained
    ));
    assert_eq!(governor.ledger_snapshot().transient_working_bytes, retained);
    drop(edges);
    drop(output);
    assert_eq!(governor.ledger_snapshot().transient_working_bytes, 0);
}

pub(crate) struct SourceBatches<'a> {
    pub(crate) inventory: &'a WorktreeInventory,
    pub(crate) enabled_mask: u32,
    reader: InventorySourceReader,
}

impl<'a> SourceBatches<'a> {
    pub(crate) fn open(
        root: &std::path::Path, inventory: &'a WorktreeInventory, enabled_mask: u32,
    ) -> Result<Self, PublishError> {
        Ok(Self { reader: InventorySourceReader::open(root)?, inventory, enabled_mask })
    }

    pub(crate) fn entries(
        &self, kind: PartitionKind,
    ) -> impl Iterator<Item = &'a WorktreeInventoryEntry> + '_ {
        self.inventory.source_entries.iter().filter(move |entry| {
            crate::scanner::is_enabled_source_rel_path_for_mask(&entry.rel_path, self.enabled_mask)
                && PartitionKind::for_source(&entry.rel_path) == Some(kind)
        })
    }

    pub(crate) fn read_batch(
        &self, entry: &'a WorktreeInventoryEntry, governor: &ResourceGovernor,
    ) -> Result<SourceBatch<'a>, PublishError> {
        let limits = governor.config();
        // A file larger than the ordinary batch threshold is admitted alone.
        let batch_limit = if entry.size_bytes > limits.max_source_batch_bytes as u64 {
            limits.max_single_source_bytes
        } else {
            limits.max_source_batch_bytes.min(limits.max_single_source_bytes)
        };
        if entry.size_bytes > batch_limit as u64 {
            return Err(ResourceBudgetError::CapacityExhausted {
                kind: "max-single-source-bytes", actual: entry.size_bytes, max: batch_limit as u64,
            }.into());
        }
        let size = entry.size_bytes as usize;
        let mut bytes = governor.budgeted_vec_with_capacity(
            size, CapacityClass::TransientWorking, PHASE, "source-batch",
        )?;
        bytes.try_resize(size, 0)?;
        self.reader.read(entry, bytes.as_mut_slice())?;
        Ok(SourceBatch { entry, bytes })
    }

    pub(crate) fn process(
        &self, kind: PartitionKind, governor: &mut ResourceGovernor,
        mut visit: impl FnMut(&SourceBatch<'_>, &mut ResourceGovernor) -> Result<(), PublishError>,
    ) -> Result<(), PublishError> {
        for entry in self.entries(kind) {
            sample_boundary(governor, "before-source-batch")?;
            {
                let batch = self.read_batch(entry, governor)?;
                visit(&batch, governor)?;
            }
            sample_boundary(governor, "after-source-batch")?;
        }
        Ok(())
    }
}

pub(crate) trait LanguagePartitionDriver {
    fn kind(&self) -> PartitionKind;

    fn extract_batch(
        &mut self, batch: &SourceBatch<'_>, sink: &mut CompactGraphSink,
        governor: &mut ResourceGovernor,
    ) -> Result<(), PublishError>;

    fn resolve_partition(
        &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink,
        dependencies: &mut DependencySink, governor: &mut ResourceGovernor,
    ) -> Result<(), PublishError>;

    fn extract_partition(
        &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink,
        governor: &mut ResourceGovernor,
    ) -> Result<(), PublishError> {
        batches.process(self.kind(), governor, |batch, governor| {
            self.extract_batch(batch, sink, governor)
        })
    }
}

pub(crate) struct DependencySink {
    forward: BudgetedVec<(CompactFileId, CompactFileId)>,
    reverse: BudgetedVec<(CompactFileId, CompactFileId)>,
    empty_forward: BudgetedVec<CompactFileId>,
    waiters: BudgetedVec<(StringId, CompactFileId)>,
}

impl DependencySink {
    pub(crate) fn new(gov: &ResourceGovernor) -> Result<Self, ResourceBudgetError> {
        Ok(Self {
            forward: gov.budgeted_vec(CapacityClass::TransientWorking, PHASE, "forward")?,
            reverse: gov.budgeted_vec(CapacityClass::TransientWorking, PHASE, "reverse")?,
            empty_forward: gov.budgeted_vec(CapacityClass::TransientWorking, PHASE, "empty-forward")?,
            waiters: gov.budgeted_vec(CapacityClass::TransientWorking, PHASE, "waiters")?,
        })
    }

    pub(crate) fn emit<'a>(
        &mut self, sink: &mut CompactGraphSink, kind: PartitionKind, source: &str,
        targets: impl IntoIterator<Item = &'a str>, waiters: impl IntoIterator<Item = &'a str>,
        preserve_empty_forward: bool, gov: &mut ResourceGovernor,
    ) -> Result<(), PublishError> {
        let source = sink.file_id(source).map_err(compact_error)?;
        let mut empty = true;
        for target in targets {
            let target = sink.file_id(target).map_err(compact_error)?;
            self.forward.try_push((source, target))?;
            self.reverse.try_push((target, source))?;
            empty = false;
        }
        if preserve_empty_forward && empty {
            self.empty_forward.try_push(source)?;
        }
        for key in waiters {
            let key = workspace_waiter_key(kind.waiter_ns(), key);
            self.emit_prefixed_waiter(sink, source, &key, gov)?;
        }
        Ok(())
    }

    pub(crate) fn emit_prefixed_waiter(
        &mut self, sink: &mut CompactGraphSink, source: CompactFileId, key: &str,
        gov: &mut ResourceGovernor,
    ) -> Result<(), PublishError> {
        let id = sink.intern(key, gov).map_err(compact_error)?;
        self.waiters.try_push((id, source))?;
        Ok(())
    }

    pub(crate) fn finish(mut self, sink: CompactGraphSink) -> Result<CompactGraphStore, PublishError> {
        let mut store = sink.finish();
        self.forward.sort_unstable_by(Ord::cmp);
        self.forward.dedup_by(|a, b| a == b);
        self.reverse.sort_unstable_by(Ord::cmp);
        self.reverse.dedup_by(|a, b| a == b);
        self.empty_forward.sort_unstable_by(Ord::cmp);
        self.empty_forward.dedup_by(|a, b| a == b);
        store.dependencies.replace_explicit(
            self.forward.as_slice(), self.reverse.as_slice(), self.empty_forward.as_slice(), &[],
        )?;
        drop(self.forward);
        drop(self.reverse);
        drop(self.empty_forward);
        self.waiters.sort_unstable_by(|a, b| {
            store.interner_str(a.0).cmp(&store.interner_str(b.0)).then(a.1.cmp(&b.1))
        });
        self.waiters.dedup_by(|a, b| a == b);
        let groups = self.waiters.as_slice().chunk_by(|a, b| a.0 == b.0);
        store.dependencies.replace_waiters_with::<ResourceBudgetError>(
            groups.clone().count(), self.waiters.len(), |writer| {
                for group in groups {
                    writer.begin(group[0].0)?;
                    for &(_, file) in group {
                        writer.push(file)?;
                    }
                }
                Ok(())
            },
        )?;
        Ok(store)
    }
}

pub(crate) fn declaration_file(path: &str, module: &str, body: &str) -> crate::ir::FileIrSummary {
    crate::ir::FileIrSummary {
        rel_path: path.to_owned(),
        module_name: module.to_owned(),
        content_blake3: body.to_owned(),
        body_fp: body.to_owned(),
        resolution_fp: body.to_owned(),
        resolution_completeness: crate::ir::IrResolutionCompleteness::ConservativeApproximate,
        has_wildcard_import: false,
        parse_error_count: 0,
        capability: crate::FileCapability {
            language: String::new(), analysis_tier: 0, parse_status: String::new(),
            symbol_resolution: String::new(), call_graph: String::new(), unresolved_references: 0,
        },
    }
}

pub(crate) fn emit_declaration_nodes(
    file: u32, nodes: Vec<crate::ir::IrNode>,
    sink: &mut CompactGraphSink, gov: &mut ResourceGovernor,
) -> Result<(), PublishError> {
    // Legacy assembly replaces an earlier duplicate with the last declaration.
    // Include the ordinal explicitly so the scratch sort requires no allocation.
    let mut order = gov.budgeted_vec_with_capacity(
        nodes.len(), CapacityClass::TransientWorking, PHASE, "declaration-node-order",
    )?;
    for (index, node) in nodes.iter().enumerate() {
        order.try_push((node.canonical_key.as_str(), index))?;
    }
    order.sort_unstable_by(Ord::cmp);
    for group in order.as_slice().chunk_by(|a, b| a.0 == b.0) {
        let (key, index) = group[group.len() - 1];
        sink.emit_node(file, key, &nodes[index], gov).map_err(compact_error)?;
    }
    Ok(())
}

/// Pending numeric path references for a drained legacy partition. Canonical
/// file IDs are assigned after all partition declarations have arrived.
pub(crate) struct LegacyPartitionDrainAdapter {
    pairs: BudgetedVec<(StringId, StringId)>,
    empty_forward: BudgetedVec<StringId>,
    waiters: BudgetedVec<(StringId, StringId)>,
}

impl LegacyPartitionDrainAdapter {
    pub(crate) fn new(gov: &ResourceGovernor) -> Result<Self, ResourceBudgetError> {
        Ok(Self {
            pairs: gov.budgeted_vec(CapacityClass::TransientWorking, PHASE, "legacy-pairs")?,
            empty_forward: gov.budgeted_vec(CapacityClass::TransientWorking, PHASE, "legacy-empty-forward")?,
            waiters: gov.budgeted_vec(CapacityClass::TransientWorking, PHASE, "legacy-waiters")?,
        })
    }

    pub(crate) fn drain(
        &mut self, kind: PartitionKind, graph: &crate::ir::GraphIr,
        sink: &mut CompactGraphSink, gov: &mut ResourceGovernor,
    ) -> Result<(), PublishError> {
        for (path, summary) in &graph.files {
            let file = sink.emit_file(summary, gov).map_err(compact_error)?;
            if let Some(meta) = graph.go_file_ownership_meta.get(path) {
                sink.emit_go_ownership(file, meta, gov).map_err(compact_error)?;
            }
            for (key, node) in graph.nodes.range(format!("{path}::")..) {
                if !key.strip_prefix(path).is_some_and(|rest| rest.starts_with("::")) {
                    break;
                }
                if node.file_path == *path {
                    sink.emit_node(file, key, node, gov).map_err(compact_error)?;
                }
            }
        }
        // Nonstandard map keys occur only on compatibility input. Preserve any
        // such node without allowing it to turn ordinary ordered scans quadratic.
        for (key, node) in &graph.nodes {
            if !key.strip_prefix(&node.file_path).is_some_and(|rest| rest.starts_with("::")) {
                let file = sink.unfinalized_file_id(&node.file_path).map_err(compact_error)?;
                sink.emit_node(file, key, node, gov).map_err(compact_error)?;
            }
        }
        for edge in &graph.edges {
            sink.defer_edge(edge, gov).map_err(compact_error)?;
        }
        for unresolved in &graph.unresolved_references {
            sink.defer_unresolved(unresolved, gov).map_err(compact_error)?;
        }
        for (file, targets) in &graph.dependencies.forward_deps {
            let file = sink.intern(file, gov).map_err(compact_error)?;
            if targets.is_empty() {
                self.empty_forward.try_push(file)?;
            }
            for target in targets {
                let target = sink.intern(target, gov).map_err(compact_error)?;
                self.pairs.try_push((file, target))?;
            }
        }
        for (key, files) in &graph.dependencies.unresolved_module_waiters {
            let key = workspace_waiter_key(kind.waiter_ns(), key);
            let key = sink.intern(&key, gov).map_err(compact_error)?;
            for file in files {
                let file = sink.intern(file, gov).map_err(compact_error)?;
                self.waiters.try_push((key, file))?;
            }
        }
        Ok(())
    }

    pub(crate) fn finalize(
        self, sink: &CompactGraphSink, dependencies: &mut DependencySink,
    ) -> Result<(), PublishError> {
        for &(file, target) in self.pairs.as_slice() {
            let file = sink.interned_file_id(file).map_err(compact_error)?;
            let target = sink.interned_file_id(target).map_err(compact_error)?;
            dependencies.forward.try_push((file, target))?;
            dependencies.reverse.try_push((target, file))?;
        }
        for &file in self.empty_forward.as_slice() {
            dependencies.empty_forward.try_push(sink.interned_file_id(file).map_err(compact_error)?)?;
        }
        for &(key, file) in self.waiters.as_slice() {
            dependencies.waiters.try_push((key, sink.interned_file_id(file).map_err(compact_error)?))?;
        }
        Ok(())
    }
}

pub(crate) fn sample_boundary(governor: &mut ResourceGovernor, phase: &'static str) -> Result<(), PublishError> {
    #[cfg(target_os = "macos")]
    governor.sample_process_memory(phase)?;
    #[cfg(not(target_os = "macos"))]
    let _ = (governor, phase);
    Ok(())
}
