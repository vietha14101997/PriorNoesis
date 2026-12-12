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
pub(crate) struct RustBatchScratch {
    governor: ResourceGovernor,
    path_bytes: usize,
    _metadata: AdmissionGuard,
    syntax: Option<AdmissionGuard>,
}

impl RustBatchScratch {
    /// Census the already parsed tree before invoking Rust extraction. Named
    /// sites include declarations, calls, arguments and scope nodes. Charging
    /// complete spans also covers copied text from nested syntax.
    pub(crate) fn admit_syntax(
        &mut self, root: tree_sitter::Node<'_>, row_width: usize,
    ) -> Result<(), ResourceBudgetError> {
        let mut cursor = root.walk();
        let mut sites = 0usize;
        let mut spans = 0usize;
        let mut depth = 0usize;
        loop {
            let node = cursor.node();
            if node.is_named() {
                sites = add_work(sites, 1, "parser-collections")?;
                spans = add_work(spans, node.end_byte() - node.start_byte(), "parser-collections")?;
                depth = depth.max(cursor.depth() as usize);
            }
            if !cursor.goto_first_child() {
                while !cursor.goto_next_sibling() {
                    if !cursor.goto_parent() {
                        // Row width is supplied by the language extractor. Four
                        // slots allow the temporary and lowered rows, including
                        // simultaneous old and replacement vector capacity.
                        let row_slots = mul_work(sites, 4, "parser-collections")?;
                        let path_copies = mul_work(sites, 4, "parser-collections")?;
                        let scope_links = mul_work(sites, depth, "parser-collections")?;
                        self.syntax = Some(admit_working_set(&mut self.governor, "parser-collections", &[
                            (row_slots, row_width), (path_copies, self.path_bytes),
                            (12, spans), (scope_links, std::mem::size_of::<usize>()),
                            (2, crate::ast_v2::BOUNDED_HASH_BUF_CAP),
                        ])?);
                        return Ok(());
                    }
                }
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
            let id = sink.intern(&key, gov).map_err(compact_error)?;
            self.waiters.try_push((id, source))?;
        }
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
