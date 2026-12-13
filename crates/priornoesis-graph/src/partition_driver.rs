//! Bounded source reads shared by the incremental language migration.
use crate::arena::StringId;
use crate::compact_ir::{CompactGraphSink, CompactGraphStore, CompactIrError};
use crate::dep_store::CompactFileId;
use crate::publish::PublishError;
use crate::resource::{AdmissionGuard, BudgetedVec, CapacityClass, ResourceBudgetError, ResourceGovernor};
use crate::scanner::{InventorySourceReader, WorktreeInventory, WorktreeInventoryEntry};
use crate::workspace_ir::{workspace_waiter_prefix, PartitionKind};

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
    bytes: BatchBytes<'a>,
}

enum BatchBytes<'a> {
    Read(BudgetedVec<u8>),
    Captured(&'a [u8]),
}

impl BatchBytes<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            BatchBytes::Read(bytes) => bytes.as_slice(),
            BatchBytes::Captured(bytes) => bytes,
        }
    }
}

impl SourceBatch<'_> {
    pub(crate) fn bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    #[cfg(any(feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-python", feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
    pub(crate) fn rust_scratch(&self, governor: &mut ResourceGovernor) -> Result<RustBatchScratch, ResourceBudgetError> {
        RustBatchScratch::admit_for_path(self.entry.rel_path.len(), governor)
    }
}

/// Estimates the Rust-owned work of one file. Source buffers have a separate
/// exact lease and the native parser is covered by the batch tripwire.
#[cfg(any(feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-python", feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
pub(crate) struct RustBatchScratch {
    governor: ResourceGovernor,
    path_bytes: usize,
    _metadata: AdmissionGuard,
    syntax: Option<AdmissionGuard>,
    extraction_rows: Option<AdmissionGuard>,
}

#[cfg(any(feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-python", feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
impl RustBatchScratch {
    pub(crate) fn admit_for_path(
        path_bytes: usize, governor: &mut ResourceGovernor,
    ) -> Result<Self, ResourceBudgetError> {
        let metadata = admit_working_set(governor, "parser-metadata", &[
            (path_bytes, 8 + std::mem::size_of::<&str>()), (1, 4096),
        ])?;
        Ok(Self {
            governor: governor.clone(), path_bytes, _metadata: metadata, syntax: None,
            extraction_rows: None,
        })
    }

    pub(crate) fn preallocate_extraction<T>(
        &mut self, capacity: usize, resource: &'static str,
    ) -> Result<Vec<T>, ResourceBudgetError> {
        if !self.governor.uses_exact_vec_layouts() {
            return Ok(Vec::new());
        }
        let reservation = admit_working_set(
            &mut self.governor, resource, &[(capacity, std::mem::size_of::<T>())],
        )?;
        let rows = crate::resource::allocate_admitted_vec(capacity, PHASE, resource)?;
        self.retain_extraction(reservation);
        Ok(rows)
    }

    #[cfg(any(feature = "lang-go", feature = "lang-swift", feature = "lang-typescript", feature = "lang-javascript"))]
    pub(crate) fn admit_extraction_payload(
        &mut self, resource: &'static str, terms: &[(usize, usize)],
    ) -> Result<(), ResourceBudgetError> {
        let reservation = admit_working_set(&mut self.governor, resource, terms)?;
        self.retain_extraction(reservation);
        Ok(())
    }

    #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
    pub(crate) fn admit_transient_guard(
        &mut self, resource: &'static str, terms: &[(usize, usize)],
    ) -> Result<AdmissionGuard, ResourceBudgetError> {
        admit_working_set(&mut self.governor, resource, terms)
    }

    #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
    pub(crate) fn admit_syntax_terms(
        &mut self, terms: &[(usize, usize)],
    ) -> Result<(), ResourceBudgetError> {
        self.syntax = Some(admit_working_set(&mut self.governor, "parser-collections", terms)?);
        Ok(())
    }

    fn retain_extraction(&mut self, reservation: AdmissionGuard) {
        match &mut self.extraction_rows {
            Some(current) => current.absorb(reservation),
            None => self.extraction_rows = Some(reservation),
        }
    }

    #[cfg(any(
        feature = "lang-rust", feature = "lang-typescript", feature = "lang-javascript",
        feature = "lang-swift", feature = "lang-java", feature = "lang-go", feature = "lang-c",
        feature = "lang-cpp", feature = "lang-csharp",
    ))]
    pub(crate) fn extraction_order<T>(
        &self, capacity: usize, resource: &'static str,
    ) -> Result<BudgetedVec<T>, ResourceBudgetError> {
        self.governor.budgeted_vec_with_capacity(capacity, CapacityClass::TransientWorking, PHASE, resource)
    }

    pub(crate) fn uses_exact_extraction_layouts(&self) -> bool {
        self.governor.uses_exact_vec_layouts()
    }

    #[cfg(feature = "lang-kotlin")]
    pub(crate) fn exact_extraction_governor(&self) -> Option<&ResourceGovernor> {
        self.uses_exact_extraction_layouts().then_some(&self.governor)
    }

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
            // Rust methods retain the impl target as their container. Other
            // named containers take their prefix from the grammar's name field.
            let field = if node.kind() == "impl_item" { "type" } else { "name" };
            node.child_by_field_name(field)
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

#[cfg(any(
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust",
    feature = "lang-python", feature = "lang-java", feature = "lang-kotlin",
    feature = "lang-swift", feature = "lang-go", feature = "lang-bash",
    feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp",
))]
pub(crate) fn reserve_extraction_rows<T>(
    scratch: Option<&mut RustBatchScratch>, capacity: usize, resource: &'static str,
) -> Result<Vec<T>, ResourceBudgetError> {
    match scratch {
        Some(scratch) if scratch.uses_exact_extraction_layouts() => {
            scratch.preallocate_extraction(capacity, resource)
        }
        _ => Ok(Vec::with_capacity(capacity)),
    }
}

pub(crate) fn count_extraction_sites(
    root: tree_sitter::Node<'_>, counts: impl Fn(&str) -> bool, resource: &'static str,
) -> Result<usize, ResourceBudgetError> {
    count_extraction_rows(root, |node| usize::from(counts(node.kind())), resource)
}

pub(crate) fn count_extraction_rows(
    root: tree_sitter::Node<'_>, rows: impl Fn(tree_sitter::Node<'_>) -> usize, resource: &'static str,
) -> Result<usize, ResourceBudgetError> {
    let mut cursor = root.walk();
    let mut sites = 0;
    loop {
        sites = add_work(sites, rows(cursor.node()), resource)?;
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return Ok(sites);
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

#[cfg(any(feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust"))]
pub(crate) fn try_collect_vec<T, U>(
    resource: &'static str,
    iter: impl ExactSizeIterator<Item = T>,
    mut map: impl FnMut(T) -> U,
) -> Result<Vec<U>, ResourceBudgetError> {
    let len = iter.len();
    let mut out = Vec::new();
    if len > 0 {
        out.try_reserve_exact(len).map_err(|_| ResourceBudgetError::AllocatorReserveFailed {
            phase: PHASE,
            resource,
            requested_bytes: (len as u64).saturating_mul(std::mem::size_of::<U>() as u64),
        })?;
        for item in iter {
            out.push(map(item));
        }
    }
    Ok(out)
}

#[cfg(any(feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust"))]
#[inline]
pub(crate) fn rkyv_str_wire_lower_bound(s: &str) -> usize {
    if s.len() <= 8 {
        8
    } else {
        s.len().saturating_add(8)
    }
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
pub(crate) const RESOLVER_ROW_WIDTH: usize = 2 * (std::mem::size_of::<crate::compact_ir::PartitionEdge>()
    + std::mem::size_of::<crate::ir::UnresolvedReference>()) + 256;

/// A query's scratch admission covers the result it is constructing. Charge
/// the rows transferred out of that scratch before starting the next query.
#[cfg(any(feature = "lang-python", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
pub(crate) struct ResolverOutputAdmission {
    governor: ResourceGovernor,
    retained: AdmissionGuard,
}

#[cfg(any(feature = "lang-python", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
impl ResolverOutputAdmission {
    pub(crate) fn new(governor: &mut ResourceGovernor) -> Result<Self, ResourceBudgetError> {
        let retained = admit_working_set(governor, "resolver-output", &[])?;
        Ok(Self {
            governor: governor.clone(),
            retained,
        })
    }

    #[cfg(any(
        feature = "lang-java", feature = "lang-rust", feature = "lang-typescript",
        feature = "lang-javascript", feature = "lang-cpp"
    ))]
    pub(crate) fn governor(&self) -> &ResourceGovernor {
        &self.governor
    }

    #[cfg(any(feature = "lang-java", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust"))]
    pub(crate) fn insert<T: Ord + ResolvedRow + 'static>(
        admission: &mut Option<&mut Self>,
        rows: &mut impl ResolverRows<T>,
        row: T,
    ) -> Result<(), ResourceBudgetError> {
        rows.try_add(row, admission.as_deref_mut())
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

    #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
    pub(crate) fn admit_bytes(
        &mut self, resource: &'static str, bytes: usize,
    ) -> Result<(), ResourceBudgetError> {
        if bytes != 0 {
            self.retained.absorb(admit_working_set(&mut self.governor, resource, &[(1, bytes)])?);
        }
        Ok(())
    }

    fn retain(&mut self, bytes: usize) -> Result<(), ResourceBudgetError> {
        if bytes != 0 {
            self.retained.absorb(admit_working_set(&mut self.governor, "resolver-output", &[(1, bytes)])?);
        }
        Ok(())
    }
}

#[cfg(any(feature = "lang-java", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-bash", feature = "lang-csharp", feature = "lang-kotlin", feature = "lang-go", feature = "lang-cpp", feature = "lang-c"))]
pub(crate) trait ResolverRows<T: 'static>: Sized {
    fn empty(owner: Option<&ResolverOutputAdmission>, resource: &'static str) -> Result<Self, ResourceBudgetError>;
    fn iter_rows(&self) -> impl ExactSizeIterator<Item = &T>;
    fn try_add(&mut self, row: T, owner: Option<&mut ResolverOutputAdmission>) -> Result<(), ResourceBudgetError>;
    fn drain_into_vec(&mut self) -> Result<Vec<T>, ResourceBudgetError>;
}

#[cfg(any(feature = "lang-java", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-bash", feature = "lang-csharp", feature = "lang-kotlin", feature = "lang-go", feature = "lang-cpp", feature = "lang-c"))]
impl<T: Ord + ResolvedRow + 'static> ResolverRows<T> for std::collections::BTreeSet<T> {
    fn empty(_: Option<&ResolverOutputAdmission>, _: &'static str) -> Result<Self, ResourceBudgetError> {
        Ok(Self::new())
    }

    fn iter_rows(&self) -> impl ExactSizeIterator<Item = &T> {
        self.iter()
    }

    fn try_add(&mut self, row: T, owner: Option<&mut ResolverOutputAdmission>) -> Result<(), ResourceBudgetError> {
        if let Some(owner) = owner {
            if self.contains(&row) {
                return Ok(());
            }
            owner.retain(row.working_bytes()?)?;
        }
        self.insert(row);
        Ok(())
    }

    fn drain_into_vec(&mut self) -> Result<Vec<T>, ResourceBudgetError> {
        let mut out = Vec::new();
        out.try_reserve_exact(self.len()).map_err(|_| ResourceBudgetError::AllocatorReserveFailed {
            phase: PHASE,
            resource: "resolver-output-drain",
            requested_bytes: (self.len() as u64).saturating_mul(std::mem::size_of::<T>() as u64),
        })?;
        for row in std::mem::take(self) {
            out.push(row);
        }
        Ok(out)
    }
}

#[cfg(any(feature = "lang-java", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-bash", feature = "lang-csharp", feature = "lang-kotlin", feature = "lang-go", feature = "lang-cpp", feature = "lang-c"))]
pub(crate) enum CompactResolverRows<T> {
    Ordinary(std::collections::BTreeSet<T>),
    Exact(BudgetedVec<T>),
}

#[cfg(any(feature = "lang-java", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-bash", feature = "lang-csharp", feature = "lang-kotlin", feature = "lang-go", feature = "lang-cpp", feature = "lang-c"))]
enum ResolverRowIter<'a, T> {
    Tree(std::collections::btree_set::Iter<'a, T>),
    Slice(std::slice::Iter<'a, T>),
}

#[cfg(any(feature = "lang-java", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-bash", feature = "lang-csharp", feature = "lang-kotlin", feature = "lang-go", feature = "lang-cpp", feature = "lang-c"))]
impl<'a, T> Iterator for ResolverRowIter<'a, T> {
    type Item = &'a T;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Tree(rows) => rows.next(),
            Self::Slice(rows) => rows.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Tree(rows) => rows.size_hint(),
            Self::Slice(rows) => rows.size_hint(),
        }
    }
}

#[cfg(any(feature = "lang-java", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-bash", feature = "lang-csharp", feature = "lang-kotlin", feature = "lang-go", feature = "lang-cpp", feature = "lang-c"))]
impl<T> ExactSizeIterator for ResolverRowIter<'_, T> {}

#[cfg(any(feature = "lang-java", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-bash", feature = "lang-csharp", feature = "lang-kotlin", feature = "lang-go", feature = "lang-cpp", feature = "lang-c"))]
impl<T: Ord + ResolvedRow + 'static> ResolverRows<T> for CompactResolverRows<T> {
    fn empty(owner: Option<&ResolverOutputAdmission>, resource: &'static str) -> Result<Self, ResourceBudgetError> {
        if let Some(owner) = owner.filter(|owner| owner.governor.uses_exact_vec_layouts()) {
            let rows = owner.governor.budgeted_vec(CapacityClass::TransientWorking, PHASE, resource)?;
            Ok(Self::Exact(rows))
        } else {
            Ok(Self::Ordinary(std::collections::BTreeSet::new()))
        }
    }

    fn iter_rows(&self) -> impl ExactSizeIterator<Item = &T> {
        match self {
            Self::Ordinary(rows) => ResolverRowIter::Tree(rows.iter()),
            Self::Exact(rows) => ResolverRowIter::Slice(rows.iter()),
        }
    }

    fn try_add(&mut self, row: T, owner: Option<&mut ResolverOutputAdmission>) -> Result<(), ResourceBudgetError> {
        match self {
            Self::Ordinary(rows) => rows.try_add(row, owner),
            Self::Exact(rows) => {
                if let Err(index) = rows.as_slice().binary_search(&row) {
                    // The active query admits construction. Transfer the
                    // owned text before growing the exact backing storage.
                    let owner = owner.expect("exact resolution rows have an admission owner");
                    let reservation = admit_working_set(
                        &mut owner.governor, "resolver-output", &[(1, row.owned_bytes()?)],
                    )?;
                    rows.try_insert(index, row)?;
                    owner.retained.absorb(reservation);
                }
                Ok(())
            }
        }
    }

    fn drain_into_vec(&mut self) -> Result<Vec<T>, ResourceBudgetError> {
        match self {
            Self::Ordinary(rows) => rows.drain_into_vec(),
            Self::Exact(rows) => {
                let mut out = Vec::new();
                out.try_reserve_exact(rows.len()).map_err(|_| ResourceBudgetError::AllocatorReserveFailed {
                    phase: PHASE,
                    resource: "resolver-output-drain",
                    requested_bytes: (rows.len() as u64).saturating_mul(std::mem::size_of::<T>() as u64),
                })?;
                out.extend(rows.drain_all());
                Ok(out)
            }
        }
    }
}

#[cfg(any(feature = "lang-java", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-bash", feature = "lang-csharp", feature = "lang-kotlin", feature = "lang-go", feature = "lang-cpp", feature = "lang-c"))]
impl ResolvedRow for String {
    fn owned_bytes(&self) -> Result<usize, ResourceBudgetError> {
        Ok(self.capacity())
    }
}

#[cfg(any(feature = "lang-java", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-bash", feature = "lang-csharp", feature = "lang-kotlin", feature = "lang-go", feature = "lang-cpp", feature = "lang-c"))]
pub(crate) trait ResolverKeys: ResolverRows<String> {
    fn record(
        &mut self, prefix: &str, name: &str, owner: &mut Option<&mut ResolverOutputAdmission>,
    ) -> Result<(), ResourceBudgetError> {
        self.record_parts(&[prefix, name], owner)
    }

    fn record_parts(
        &mut self, parts: &[&str], owner: &mut Option<&mut ResolverOutputAdmission>,
    ) -> Result<(), ResourceBudgetError>;

    fn retain_keys(&mut self, keep: impl FnMut(&String) -> bool);
}

#[cfg(any(feature = "lang-java", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-bash", feature = "lang-csharp", feature = "lang-kotlin", feature = "lang-go", feature = "lang-cpp", feature = "lang-c"))]
impl ResolverKeys for std::collections::BTreeSet<String> {
    fn record_parts(
        &mut self, parts: &[&str], _: &mut Option<&mut ResolverOutputAdmission>,
    ) -> Result<(), ResourceBudgetError> {
        self.insert(parts.concat());
        Ok(())
    }

    fn retain_keys(&mut self, keep: impl FnMut(&String) -> bool) {
        self.retain(keep);
    }
}

#[cfg(any(feature = "lang-java", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-bash", feature = "lang-csharp", feature = "lang-kotlin", feature = "lang-go", feature = "lang-cpp", feature = "lang-c"))]
impl ResolverKeys for CompactResolverRows<String> {
    fn record_parts(
        &mut self, parts: &[&str], owner: &mut Option<&mut ResolverOutputAdmission>,
    ) -> Result<(), ResourceBudgetError> {
        let keys = match self {
            Self::Ordinary(keys) => return keys.record_parts(parts, owner),
            Self::Exact(keys) => keys,
        };
        let Err(index) = keys.as_slice().binary_search_by(|key| {
            key.bytes().cmp(parts.iter().flat_map(|part| part.bytes()))
        }) else {
            return Ok(());
        };
        const RESOURCE: &str = "resolver-dependency-text";
        let capacity = parts.iter().try_fold(0usize, |bytes, part| add_work(bytes, part.len(), RESOURCE))?;
        let owner = owner.as_deref_mut().expect("exact dependency rows have an admission owner");
        let reservation = admit_working_set(&mut owner.governor, RESOURCE, &[(1, capacity)])?;
        let mut text = crate::resource::allocate_admitted_vec(capacity, PHASE, RESOURCE)?;
        for part in parts {
            text.extend_from_slice(part.as_bytes());
        }
        keys.try_insert(index, String::from_utf8(text).expect("copied UTF-8 dependency key"))?;
        owner.retained.absorb(reservation);
        Ok(())
    }

    fn retain_keys(&mut self, keep: impl FnMut(&String) -> bool) {
        match self {
            Self::Ordinary(keys) => keys.retain(keep),
            Self::Exact(keys) => keys.retain(keep),
        }
    }
}

#[cfg(any(feature = "lang-bash", feature = "lang-csharp", feature = "lang-kotlin", feature = "lang-go", feature = "lang-cpp", feature = "lang-c", feature = "lang-java"))]
pub(crate) trait DependencyKeyRows {
    fn keys(&self) -> impl ExactSizeIterator<Item = &String>;
}

#[cfg(any(feature = "lang-bash", feature = "lang-csharp", feature = "lang-kotlin", feature = "lang-go", feature = "lang-cpp", feature = "lang-c", feature = "lang-java"))]
impl DependencyKeyRows for std::collections::BTreeSet<String> {
    fn keys(&self) -> impl ExactSizeIterator<Item = &String> {
        self.iter()
    }
}

#[cfg(any(feature = "lang-bash", feature = "lang-csharp", feature = "lang-kotlin", feature = "lang-go", feature = "lang-cpp", feature = "lang-c", feature = "lang-java"))]
pub(crate) struct DependencyKeySet {
    keys: CompactResolverRows<String>,
    owner: Option<ResolverOutputAdmission>,
}

#[cfg(any(feature = "lang-bash", feature = "lang-csharp", feature = "lang-kotlin", feature = "lang-go", feature = "lang-cpp", feature = "lang-c", feature = "lang-java"))]
impl DependencyKeySet {
    pub(crate) fn new(
        governor: Option<&mut ResourceGovernor>, resource: &'static str,
    ) -> Result<Self, ResourceBudgetError> {
        let owner = governor.map(ResolverOutputAdmission::new).transpose()?;
        Ok(Self { keys: CompactResolverRows::empty(owner.as_ref(), resource)?, owner })
    }

    #[cfg(feature = "lang-cpp")]
    pub(crate) fn for_query(
        owner: Option<&mut ResolverOutputAdmission>, resource: &'static str,
    ) -> Result<Self, ResourceBudgetError> {
        Self::new(owner.map(|admission| &mut admission.governor), resource)
    }

    pub(crate) fn record(&mut self, parts: &[&str]) -> Result<(), ResourceBudgetError> {
        self.keys.record_parts(parts, &mut self.owner.as_mut())
    }

    #[cfg(any(feature = "lang-go", feature = "lang-java"))]
    pub(crate) fn retain(&mut self, keep: impl FnMut(&String) -> bool) {
        self.keys.retain_keys(keep);
    }

    #[cfg(feature = "lang-java")]
    pub(crate) fn governor(&self) -> Option<&ResourceGovernor> {
        self.owner.as_ref().map(ResolverOutputAdmission::governor)
    }

    #[cfg(feature = "lang-java")]
    pub(crate) fn is_exact(&self) -> bool {
        matches!(self.keys, CompactResolverRows::Exact(_))
    }

    pub(crate) fn into_unmetered_keys(self) -> std::collections::BTreeSet<String> {
        match self.keys {
            CompactResolverRows::Ordinary(keys) if self.owner.is_none() => keys,
            _ => unreachable!("only unmetered resolution converts to legacy dependency sets"),
        }
    }
}

#[cfg(any(feature = "lang-bash", feature = "lang-csharp", feature = "lang-kotlin", feature = "lang-go", feature = "lang-cpp", feature = "lang-c", feature = "lang-java"))]
impl DependencyKeyRows for DependencyKeySet {
    fn keys(&self) -> impl ExactSizeIterator<Item = &String> {
        self.keys.iter_rows()
    }
}

#[cfg(any(feature = "lang-python", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
pub(crate) trait ResolvedRow {
    fn owned_bytes(&self) -> Result<usize, ResourceBudgetError>;

    fn working_bytes(&self) -> Result<usize, ResourceBudgetError> {
        add_work(RESOLVER_ROW_WIDTH, self.owned_bytes()?, "resolver-output")
    }
}

#[cfg(any(feature = "lang-python", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
fn resolution_text<'a>(
    vector: &'a Vec<String>, scalars: impl Iterator<Item = &'a String>, resource: &'static str,
) -> Result<usize, ResourceBudgetError> {
    let rows = mul_work(vector.capacity(), std::mem::size_of::<String>(), resource)?;
    vector.iter().chain(scalars).try_fold(rows, |bytes, value| {
        add_work(bytes, value.capacity(), resource)
    })
}

#[cfg(any(
    feature = "lang-python", feature = "lang-rust",
    feature = "lang-typescript", feature = "lang-javascript",
    feature = "lang-swift", feature = "lang-kotlin", feature = "lang-go", feature = "lang-java",
    feature = "lang-bash", feature = "lang-c", feature = "lang-cpp", feature = "lang-csharp",
))]
impl ResolvedRow for crate::compact_ir::PartitionEdge {
    fn owned_bytes(&self) -> Result<usize, ResourceBudgetError> {
        resolution_text(&self.evidence,
            [&self.src, &self.dst, &self.site_file].into_iter(), "resolver-output")
    }
}

#[cfg(any(feature = "lang-python", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
impl ResolvedRow for crate::ir::UnresolvedReference {
    fn owned_bytes(&self) -> Result<usize, ResourceBudgetError> {
        use crate::ir::UnresolvedRefReason;
        const RESOURCE: &str = "resolver-output";
        let mut bytes = add_work(self.file.capacity(), self.raw_target.capacity(), RESOURCE)?;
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

#[cfg(any(feature = "lang-swift", feature = "lang-kotlin", feature = "lang-bash", feature = "lang-c", feature = "lang-cpp", feature = "lang-csharp", feature = "lang-go"))]
enum ResolverVecStorage<T> {
    Ordinary(Vec<T>),
    Exact(BudgetedVec<T>),
}

#[cfg(any(feature = "lang-swift", feature = "lang-kotlin", feature = "lang-bash", feature = "lang-c", feature = "lang-cpp", feature = "lang-csharp", feature = "lang-go"))]
pub(crate) struct ResolverVec<T> {
    rows: ResolverVecStorage<T>,
    retained: Option<ResolverOutputAdmission>,
}

#[cfg(any(feature = "lang-swift", feature = "lang-kotlin", feature = "lang-bash", feature = "lang-c", feature = "lang-cpp", feature = "lang-csharp", feature = "lang-go"))]
impl<T: ResolvedRow> ResolverVec<T> {
    pub(crate) fn new(
        governor: Option<&mut ResourceGovernor>, resource: &'static str,
    ) -> Result<Self, ResourceBudgetError> {
        let mut rows = ResolverVecStorage::Ordinary(Vec::new());
        if let Some(governor) = governor.as_deref().filter(|governor| governor.uses_exact_vec_layouts()) {
            rows = ResolverVecStorage::Exact(governor.budgeted_vec(CapacityClass::TransientWorking, PHASE, resource)?);
        }
        let retained = governor.map(ResolverOutputAdmission::new).transpose()?;
        Ok(Self { rows, retained })
    }

    #[cfg(any(feature = "lang-c", feature = "lang-cpp"))]
    pub(crate) fn for_query(
        owner: Option<&mut ResolverOutputAdmission>, resource: &'static str,
    ) -> Result<Self, ResourceBudgetError> {
        Self::new(owner.map(|admission| &mut admission.governor), resource)
    }

    pub(crate) fn try_push(&mut self, row: T) -> Result<(), ResourceBudgetError> {
        let reservation = self.retained.as_mut().map(|owner| {
            let bytes = match &self.rows {
                ResolverVecStorage::Exact(_) => row.owned_bytes()?,
                ResolverVecStorage::Ordinary(_) => row.working_bytes()?,
            };
            admit_working_set(&mut owner.governor, "resolver-output", &[(1, bytes)])
        }).transpose()?;
        match &mut self.rows {
            ResolverVecStorage::Ordinary(rows) => rows.push(row),
            ResolverVecStorage::Exact(rows) => rows.try_push(row)?,
        }
        if let Some(reservation) = reservation {
            self.retained.as_mut().expect("reserved resolution rows have an owner").retained.absorb(reservation);
        }
        Ok(())
    }

    #[cfg(any(feature = "lang-cpp", feature = "lang-go"))]
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
        match &mut self.rows {
            ResolverVecStorage::Ordinary(rows) => rows.retain(keep),
            ResolverVecStorage::Exact(rows) => {
                let mut released = 0;
                rows.retain(|row| {
                    let keep = keep(row);
                    if !keep {
                        count_released_row(row, &mut released);
                    }
                    keep
                });
                self.retained.as_mut().expect("exact rows have a text owner").retained.release_part(released);
            }
        }
    }

    pub(crate) fn into_unmetered_rows(self) -> Vec<T> {
        match self.rows {
            ResolverVecStorage::Ordinary(rows) if self.retained.is_none() => rows,
            _ => unreachable!("only unmetered resolution converts to legacy rows"),
        }
    }

    pub(crate) fn sort_and_dedup(&mut self)
    where
        T: Ord,
    {
        match &mut self.rows {
            ResolverVecStorage::Ordinary(rows) => {
                rows.sort_unstable();
                rows.dedup();
            }
            ResolverVecStorage::Exact(rows) => {
                rows.sort_unstable_by(Ord::cmp);
                let mut released = 0;
                rows.dedup_by(|later, previous| {
                    let duplicate = later == previous;
                    if duplicate {
                        count_released_row(later, &mut released);
                    }
                    duplicate
                });
                self.retained.as_mut().expect("exact rows have a text owner").retained.release_part(released);
            }
        }
    }
}

#[cfg(any(feature = "lang-python", feature = "lang-swift", feature = "lang-kotlin", feature = "lang-bash", feature = "lang-c", feature = "lang-cpp", feature = "lang-csharp", feature = "lang-go"))]
pub(crate) fn count_released_row(row: &impl ResolvedRow, released: &mut u64) {
    // The row's owned capacity was measured and reserved before insertion.
    let bytes = row.owned_bytes().expect("stored resolution row has admitted capacity") as u64;
    *released = released.checked_add(bytes).expect("removed rows were charged to one owner");
}

#[cfg(any(feature = "lang-swift", feature = "lang-kotlin", feature = "lang-bash", feature = "lang-c", feature = "lang-cpp", feature = "lang-csharp", feature = "lang-go"))]
impl<T> AsRef<[T]> for ResolverVec<T> {
    fn as_ref(&self) -> &[T] {
        match &self.rows {
            ResolverVecStorage::Ordinary(rows) => rows,
            ResolverVecStorage::Exact(rows) => rows.as_slice(),
        }
    }
}

#[cfg(any(feature = "lang-swift", feature = "lang-kotlin", feature = "lang-bash", feature = "lang-c", feature = "lang-cpp", feature = "lang-csharp", feature = "lang-go"))]
impl<T> std::ops::Deref for ResolverVec<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        self.as_ref()
    }
}

#[cfg(all(test, any(feature = "lang-kotlin", feature = "lang-swift")))]
#[test]
fn resolver_output_keeps_prior_query_evidence_admitted() {
    use crate::compact_ir::PartitionEdge;
    use crate::ir::EdgeProvenanceKind;
    use crate::RelationKind;
    use crate::resource::ResourceBudgetConfig;

    let mut governor = ResourceGovernor::new(ResourceBudgetConfig {
        max_working_buffer_bytes: 4096,
        ..ResourceBudgetConfig::default()
    });
    let edge = || PartitionEdge::new("source", "target", RelationKind::Calls,
        EdgeProvenanceKind::LexicalDirectCall, "file", 1, vec!["x".repeat(2048)]);
    let mut edges = ResolverVec::new(Some(&mut governor), "resolver-edges").unwrap();
    edges.try_push(edge()).unwrap();
    let retained = governor.ledger_snapshot().transient_working_bytes;
    assert!(retained >= 2048);
    assert!(matches!(
        edges.try_push(edge()),
        Err(ResourceBudgetError::WorkingBudgetExceeded { resource: "resolver-output", accounted_bytes, .. })
            if accounted_bytes == retained
    ));
    assert_eq!(governor.ledger_snapshot().transient_working_bytes, retained);
    drop(edges);
    assert_eq!(governor.ledger_snapshot().transient_working_bytes, 0);

    let mut governor = ResourceGovernor::new(ResourceBudgetConfig::default()).for_dirty_overlay();
    let mut edges = ResolverVec::new(Some(&mut governor), "resolver-edges").unwrap();
    let sample = edge();
    let owned = sample.owned_bytes().unwrap() as u64;
    edges.try_push(sample).unwrap();
    edges.try_push(edge()).unwrap();
    let before = governor.ledger_snapshot().transient_working_bytes;
    edges.sort_and_dedup();
    assert_eq!(edges.len(), 1);
    assert_eq!(before - governor.ledger_snapshot().transient_working_bytes, owned);
    #[cfg(any(feature = "lang-cpp", feature = "lang-go"))]
    {
        edges.retain(|_| false);
        assert!(edges.is_empty());
        assert_eq!(before - governor.ledger_snapshot().transient_working_bytes, 2 * owned);
    }
    drop(edges);
    assert_eq!(governor.ledger_snapshot().transient_working_bytes, 0);
}

enum BatchInput<'a> {
    Worktree(InventorySourceReader),
    Captured {
        source_bytes: &'a [&'a [u8]],
        manifest_bytes: &'a [&'a [u8]],
    },
}

pub(crate) struct CapturedInventory<'a> {
    pub(crate) inventory: WorktreeInventory,
    source_bytes: Vec<&'a [u8]>,
    manifest_bytes: Vec<&'a [u8]>,
    _admission: AdmissionGuard,
}

impl<'a> CapturedInventory<'a> {
    pub(crate) fn admitted_bytes(&self) -> u64 {
        self._admission.bytes()
    }

    pub(crate) fn new(
        changes: &'a crate::delta_view::DirtyChangeSet,
        manifests: &'a std::collections::BTreeMap<String, Vec<u8>>,
        gov: &mut ResourceGovernor,
    ) -> Result<Self, ResourceBudgetError> {
        use crate::resource::allocate_admitted_vec;
        use crate::scanner::{self, WorktreeSnapshotDigest};
        use std::collections::BTreeSet;
        use std::mem::size_of;

        const RESOURCE: &str = "captured-inventory";
        const PATH_SET_ROW: usize = 12 * (size_of::<String>() + size_of::<usize>()) + 128;
        let mut payload_bytes = 0;
        let source_count = changes.upserted_entries().filter(|(path, _)| {
            PartitionKind::for_source(path).is_some_and(PartitionKind::is_compiled)
        }).try_fold(0, |count, (path, _)| {
            payload_bytes = add_work(payload_bytes, path.len(), RESOURCE)?;
            add_work(count, 1, RESOURCE)
        })?;
        fn recognized_manifest(path: &str) -> bool {
            let file = path.rsplit(['/', '\\']).next().unwrap_or(path);
            let suffix = file.as_bytes();
            matches!(file, "Cargo.toml" | "tsconfig.json" | "jsconfig.json" | "package.json" | "go.mod" | "go.work")
                || file.eq_ignore_ascii_case("Directory.Build.props")
                || file.eq_ignore_ascii_case("Directory.Build.targets")
                || (suffix.len() > 7 && suffix[suffix.len() - 7..].eq_ignore_ascii_case(b".csproj"))
        }
        let mut manifest_count = 0;
        for path in manifests.keys().filter(|path| recognized_manifest(path)) {
            payload_bytes = add_work(payload_bytes, path.len(), RESOURCE)?;
            manifest_count = add_work(manifest_count, 1, RESOURCE)?;
        }
        let mut admission = admit_working_set(gov, RESOURCE, &[
            (source_count, size_of::<WorktreeInventoryEntry>() + size_of::<&[u8]>()),
            (manifest_count, size_of::<WorktreeInventoryEntry>() + size_of::<&[u8]>()),
            (1, payload_bytes),
        ])?;
        let mut sources = allocate_admitted_vec(source_count, PHASE, "captured-source-entries")?;
        let mut source_bytes = allocate_admitted_vec(source_count, PHASE, "captured-source-references")?;
        let source_order_bytes = size_of::<(&str, usize, &[u8], PartitionKind)>();
        let _source_order = admit_working_set(gov, RESOURCE, &[(source_count, source_order_bytes)])?;
        let mut source_order = allocate_admitted_vec(source_count, PHASE, "captured-source-order")?;
        let mut c_rejected = BTreeSet::new();
        let mut cpp_rejected = BTreeSet::new();
        let mut kotlin = scanner::KotlinPhysicalInventory::default();
        let mut swift = scanner::SwiftPhysicalInventory::default();

        fn copy_path(path: &[u8], separators: bool, resource: &'static str) -> Result<String, ResourceBudgetError> {
            let mut buf = crate::resource::allocate_admitted_vec(path.len(), PHASE, resource)?;
            if separators {
                buf.extend(path.iter().map(|&byte| if byte == b'\\' { b'/' } else { byte }));
            } else {
                buf.extend_from_slice(path);
            }
            Ok(String::from_utf8(buf).expect("path input was UTF-8"))
        }

        for (ordinal, (path, bytes)) in changes.upserted_entries().enumerate() {
            let Some(kind) = PartitionKind::for_source(path).filter(|kind| kind.is_compiled()) else {
                continue;
            };
            // The older language builders trim before normalizing. Kotlin and
            // Swift use the workspace path without whitespace normalization.
            let path = if matches!(kind, PartitionKind::Kotlin | PartitionKind::Swift) {
                path
            } else {
                path.trim().trim_start_matches("./")
            };
            source_order.push((path, ordinal, bytes, kind));
        }
        source_order.sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| b.1.cmp(&a.1)));
        source_order.dedup_by(|a, b| a.0 == b.0);
        for (path, _, bytes, kind) in source_order {
            let extra = match kind {
                PartitionKind::C if scanner::is_c_header_path(path) && !scanner::is_c_source_admitted(path, bytes) =>
                    Some(&mut c_rejected),
                PartitionKind::Cpp if scanner::is_cpp_header_path(path) && !scanner::is_cpp_source_admitted(path, bytes) =>
                    Some(&mut cpp_rejected),
                PartitionKind::Kotlin if !scanner::is_kotlin_source_admitted(path, bytes) =>
                    Some(&mut kotlin.rejected_kt_paths),
                PartitionKind::Swift if !scanner::is_swift_source_admitted(path, bytes) =>
                    Some(&mut swift.rejected_swift_paths),
                PartitionKind::Java if cfg!(feature = "lang-kotlin") =>
                    Some(&mut kotlin.colocated_java_paths),
                _ => None,
            };
            if let Some(extra) = extra {
                admission.absorb(admit_working_set(gov, RESOURCE, &[(1, PATH_SET_ROW), (1, path.len())])?);
                extra.insert(copy_path(path.as_bytes(), false, "captured-source-path")?);
                if kind != PartitionKind::Java {
                    continue;
                }
            }
            sources.push(WorktreeInventoryEntry {
                rel_path: copy_path(path.as_bytes(), false, "captured-source-path")?,
                size_bytes: bytes.len() as u64,
                content_blake3: *blake3::hash(bytes).as_bytes(),
            });
            source_bytes.push(bytes);
        }
        // Canonical path collisions were last-wins in the legacy ordered map.
        let _order = admit_working_set(gov, RESOURCE, &[
            (manifest_count, size_of::<(String, usize, &[u8])>()),
        ])?;
        let mut manifest_order = allocate_admitted_vec(manifest_count, PHASE, "captured-manifest-order")?;
        for (ordinal, (path, bytes)) in manifests.iter().enumerate().filter(|(_, (path, _))| recognized_manifest(path)) {
            let mut tail = path.as_bytes();
            while tail.starts_with(b"./") || tail.starts_with(b".\\") {
                tail = &tail[2..];
            }
            let path = copy_path(tail, true, "captured-manifest-path")?;
            manifest_order.push((path, ordinal, bytes.as_slice()));
        }
        manifest_order.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
        manifest_order.dedup_by(|a, b| a.0 == b.0);
        let mut manifest_entries = allocate_admitted_vec(manifest_order.len(), PHASE, "captured-manifest-entries")?;
        let mut manifest_bytes = allocate_admitted_vec(manifest_order.len(), PHASE, "captured-manifest-references")?;
        for (path, _, bytes) in manifest_order {
            manifest_entries.push(WorktreeInventoryEntry {
                rel_path: path,
                size_bytes: bytes.len() as u64,
                content_blake3: *blake3::hash(bytes).as_bytes(),
            });
            manifest_bytes.push(bytes);
        }
        Ok(Self {
            inventory: WorktreeInventory {
                digest: WorktreeSnapshotDigest {
                    git_oid_len: 0, git_head_oid: [0; 32], dirty_sig: [0; 16], file_count: sources.len(),
                },
                source_entries: sources,
                manifest_entries,
                c_rejected_header_paths: c_rejected,
                cpp_rejected_header_paths: cpp_rejected,
                kotlin_inventory: kotlin,
                swift_inventory: swift,
                skipped_symlinks: Vec::new(),
                skipped_special_files: Vec::new(),
            },
            source_bytes,
            manifest_bytes,
            _admission: admission,
        })
    }
}

pub(crate) struct SourceBatches<'a> {
    pub(crate) inventory: &'a WorktreeInventory,
    pub(crate) enabled_mask: u32,
    reader: BatchInput<'a>,
}

impl<'a> SourceBatches<'a> {
    pub(crate) fn open(
        root: &std::path::Path, inventory: &'a WorktreeInventory, enabled_mask: u32,
    ) -> Result<Self, PublishError> {
        Ok(Self { reader: BatchInput::Worktree(InventorySourceReader::open(root)?), inventory, enabled_mask })
    }

    pub(crate) fn captured(catalog: &'a CapturedInventory<'a>) -> Self {
        Self {
            reader: BatchInput::Captured { source_bytes: &catalog.source_bytes, manifest_bytes: &catalog.manifest_bytes },
            inventory: &catalog.inventory,
            enabled_mask: crate::scanner::enabled_implemented_langs_mask(),
        }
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
        match &self.reader {
            BatchInput::Worktree(reader) => Self::read_worktree_batch(reader, entry, governor),
            BatchInput::Captured { source_bytes, .. } => {
                let index = self.inventory.source_entries.binary_search_by(|other| other.rel_path.cmp(&entry.rel_path))
                    .expect("captured source has a catalog row");
                Ok(SourceBatch { entry, bytes: BatchBytes::Captured(source_bytes[index]) })
            }
        }
    }

    pub(crate) fn read_manifest_batch(
        &self, entry: &'a WorktreeInventoryEntry, governor: &ResourceGovernor,
    ) -> Result<SourceBatch<'a>, PublishError> {
        match &self.reader {
            BatchInput::Worktree(reader) => Self::read_worktree_batch(reader, entry, governor),
            BatchInput::Captured { manifest_bytes, .. } => {
                let index = self.inventory.manifest_entries.binary_search_by(|other| other.rel_path.cmp(&entry.rel_path))
                    .expect("captured manifest has a catalog row");
                Ok(SourceBatch { entry, bytes: BatchBytes::Captured(manifest_bytes[index]) })
            }
        }
    }

    fn read_worktree_batch(
        reader: &InventorySourceReader, entry: &'a WorktreeInventoryEntry, governor: &ResourceGovernor,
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
        reader.read(entry, bytes.as_mut_slice())?;
        Ok(SourceBatch { entry, bytes: BatchBytes::Read(bytes) })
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

#[cfg(any(feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-csharp"))]
pub(crate) struct PartitionManifests<'a> {
    entries: BudgetedVec<(&'a str, usize, BatchBytes<'a>)>,
}

#[cfg(any(feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-csharp"))]
impl<'a> PartitionManifests<'a> {
    pub(crate) fn load(
        batches: &SourceBatches<'a>, gov: &mut ResourceGovernor,
        accepts: impl Fn(&str) -> bool, normalize: impl Fn(&'a str) -> &'a str,
    ) -> Result<Self, PublishError> {
        const RESOURCE: &str = "partition-manifests";
        let inputs = batches.inventory.manifest_entries.iter().filter(|entry| accepts(&entry.rel_path));
        let n = inputs.clone().count();
        let mut entries = gov.budgeted_vec_with_capacity(n, CapacityClass::TransientWorking, PHASE, RESOURCE)?;
        for (ordinal, entry) in inputs.enumerate() {
            let batch = batches.read_manifest_batch(entry, gov)?;
            let normalized = normalize(&entry.rel_path);
            entries.try_push((normalized, ordinal, batch.bytes))?;
        }
        entries.sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| b.1.cmp(&a.1)));
        entries.dedup_by(|a, b| a.0 == b.0);
        Ok(Self { entries })
    }

    #[cfg(any(feature = "lang-typescript", feature = "lang-javascript", feature = "lang-csharp"))]
    pub(crate) fn get(&self, path: &str) -> Option<&[u8]> {
        let entries = self.entries.as_slice();
        let index = entries.binary_search_by(|row| row.0.cmp(path)).ok()?;
        Some(entries[index].2.as_slice())
    }

    pub(crate) fn iter(&self) -> impl ExactSizeIterator<Item = (&str, &[u8])> {
        self.entries.as_slice().iter().map(|(path, _, bytes)| (*path, bytes.as_slice()))
    }

    #[cfg(any(feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust"))]
    pub(crate) fn parse_working_bytes(&self) -> Result<usize, ResourceBudgetError> {
        const RESOURCE: &str = "manifest-parser";
        self.iter().try_fold(0, |total, (path, bytes)| {
            // Scalars and separators bound token/container rows. Cargo
            // may compare retained declarations from multiple manifests.
            let rows = bytes.iter().filter(|&&ch| matches!(ch, b',' | b':' | b'[' | b'{'
                | b'=' | b'\n')).count();
            let text = add_work(path.len(), bytes.len(), RESOURCE)?;
            let rows = mul_work(rows, 192, RESOURCE)?;
            add_work(total, add_work(text, rows, RESOURCE)?, RESOURCE)
        })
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
        cache_rows: Option<crate::ir_cache::CacheRowVisitor<'_>>,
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
            if let Some(prefix) = workspace_waiter_prefix(kind.waiter_ns(), key) {
                const RESOURCE: &str = "waiter-key-prefix";
                let bytes = add_work(add_work(prefix.len(), 1, RESOURCE)?, key.len(), RESOURCE)?;
                let mut prefixed = gov.budgeted_vec_with_capacity(bytes, CapacityClass::TransientWorking, PHASE, RESOURCE)?;
                prefixed.try_extend_from_slice(prefix.as_bytes())?;
                prefixed.try_push(b':')?;
                prefixed.try_extend_from_slice(key.as_bytes())?;
                self.emit_prefixed_waiter(sink, source, std::str::from_utf8(prefixed.as_slice()).expect("UTF-8 key"), gov)?;
            } else {
                self.emit_prefixed_waiter(sink, source, key, gov)?;
            }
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

#[cfg(any(
    feature = "lang-python", feature = "lang-rust", feature = "lang-java",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-go",
    feature = "lang-bash", feature = "lang-c", feature = "lang-cpp", feature = "lang-csharp",
))]
pub(crate) fn visit_keyed_declarations<T>(
    file_path: &str,
    symbols: &[T],
    symbol_key: impl Fn(&T) -> &priornoesis_symbol::SymbolKey,
    gov: &mut ResourceGovernor,
    mut emit: impl FnMut(&str, Option<&T>, &mut ResourceGovernor) -> Result<(), PublishError>,
) -> Result<(), PublishError> {
    const ORDER: &str = "declaration-node-order";
    const TEXT: &str = "declaration-node-text";
    let count = add_work(symbols.len(), 1, ORDER)?;
    let mut text = admit_working_set(gov, TEXT, &[])?;
    let mut order = gov.budgeted_vec_with_capacity(count, CapacityClass::TransientWorking, PHASE, ORDER)?;

    // The input ordinal breaks ties so the last declaration wins, as it
    // did in the ordered compatibility map.
    let module = (None, [file_path, "::<module>#module", "", "", "", "", "", "", ""]);
    let symbols_by_key = symbols.iter().enumerate()
        .map(|(index, symbol)| (Some(index), symbol_key(symbol).canonical_parts()));
    for (index, parts) in std::iter::once(module).chain(symbols_by_key) {
        let len = parts.iter().try_fold(0usize, |len, part| add_work(len, part.len(), TEXT))?;
        let reservation = admit_working_set(gov, TEXT, &[(1, len)])?;
        let mut bytes = crate::resource::allocate_admitted_vec(len, PHASE, TEXT)?;
        for part in parts {
            bytes.extend_from_slice(part.as_bytes());
        }
        let key = String::from_utf8(bytes).expect("copied UTF-8 declaration key");
        order.try_push((key, index))?;
        text.absorb(reservation);
    }
    order.sort_unstable_by(Ord::cmp);
    for group in order.as_slice().chunk_by(|(left, _), (right, _)| left == right) {
        let (key, index) = group.last().expect("declaration key group is nonempty");
        emit(key, index.map(|index| &symbols[index]), gov)?;
    }
    Ok(())
}

#[cfg(any(
    feature = "lang-python", feature = "lang-rust", feature = "lang-typescript",
    feature = "lang-javascript", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go",
    feature = "lang-cpp",
))]
pub(crate) fn visit_borrowed_declarations<T>(
    symbols: &[T],
    symbol_key: impl Fn(&T) -> &str,
    gov: &mut ResourceGovernor,
    mut emit: impl FnMut(&str, &T, &mut ResourceGovernor) -> Result<(), PublishError>,
) -> Result<(), PublishError> {
    let mut order = gov.budgeted_vec_with_capacity(
        symbols.len(), CapacityClass::TransientWorking, PHASE, "declaration-node-order",
    )?;
    for (index, symbol) in symbols.iter().enumerate() {
        order.try_push((symbol_key(symbol), index))?;
    }
    order.sort_unstable_by(Ord::cmp);
    for group in order.as_slice().chunk_by(|(left, _), (right, _)| left == right) {
        let &(key, index) = group.last().expect("declaration key group is nonempty");
        emit(key, &symbols[index], gov)?;
    }
    Ok(())
}

#[cfg(all(test, feature = "lang-python"))]
pub(crate) fn emit_declaration_nodes(
    file: u32, nodes: impl IntoIterator<Item = crate::ir::IrNode>,
    sink: &mut CompactGraphSink, gov: &mut ResourceGovernor,
) -> Result<(), PublishError> {
    // Legacy assembly retains the last duplicate declaration. Include its
    // input ordinal so an unstable in-place sort gives the same winner.
    if gov.uses_exact_vec_layouts() {
        const RESOURCE: &str = "declaration-node-order";
        let mut owned_text = admit_working_set(gov, "declaration-node-text", &[])?;
        let mut rows = gov.budgeted_vec(CapacityClass::TransientWorking, PHASE, RESOURCE)?;
        for (index, node) in nodes.into_iter().enumerate() {
            // The current declaration was assembled under the live parser
            // lease. Its copied text must stay charged through compact emission.
            let bytes = [
                &node.canonical_key, &node.file_path, &node.module_name,
                &node.name, &node.qualified_name, &node.kind, &node.resolution_fp,
            ].into_iter().chain(node.container.iter()).chain(node.ast_v2_fp.iter())
                .chain(node.docstring.iter()).try_fold(0usize, |bytes, text| {
                    add_work(bytes, text.capacity(), RESOURCE)
                })?;
            let next = admit_working_set(gov, "declaration-node-text", &[(1, bytes)])?;
            rows.try_push((index, node))?;
            owned_text.absorb(next);
        }
        rows.sort_unstable_by(|(left_index, left), (right_index, right)| {
            left.canonical_key.cmp(&right.canonical_key).then_with(|| left_index.cmp(right_index))
        });
        for group in rows.as_slice().chunk_by(|(_, left), (_, right)| {
            left.canonical_key == right.canonical_key
        }) {
            let (_, node) = group.last().expect("declaration group is nonempty");
            sink.emit_node(file, &node.canonical_key, node, gov).map_err(compact_error)?;
        }
        return Ok(());
    }

    let nodes: Vec<_> = nodes.into_iter().collect();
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

pub(crate) fn sample_boundary(governor: &mut ResourceGovernor, phase: &'static str) -> Result<(), PublishError> {
    #[cfg(target_os = "macos")]
    governor.sample_process_memory(phase)?;
    #[cfg(not(target_os = "macos"))]
    let _ = (governor, phase);
    Ok(())
}
