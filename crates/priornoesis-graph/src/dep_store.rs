use crate::arena::StringId;
use crate::resource::{BudgetedVec, CapacityClass, ResourceBudgetError, ResourceGovernor};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct CompactFileId(pub u32);

pub const JAVA_ROLE_NONE: u8 = 0;
pub const JAVA_ROLE_PROVIDER: u8 = 1;
pub const JAVA_ROLE_CONSUMER_ONLY: u8 = 2;

pub const GO_ROLE_NONE: u8 = 0;
pub const GO_ROLE_NON_TEST: u8 = 1;
pub const GO_ROLE_WHITE_BOX: u8 = 2;
pub const GO_ROLE_BLACK_BOX: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JavaPkgGroupRec {
    pub module_root: StringId,
    pub declared_package: StringId,
    pub providers_offset: u32,
    pub providers_len: u32,
    pub consumer_only_offset: u32,
    pub consumer_only_len: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GoPkgGroupRec {
    pub rel_dir: StringId,
    pub declared_package: StringId,
    pub non_test_offset: u32,
    pub non_test_len: u32,
    pub white_box_offset: u32,
    pub white_box_len: u32,
    pub black_box_offset: u32,
    pub black_box_len: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KtTaintGroupTable;

pub struct FileBitSet {
    words: BudgetedVec<u64>,
    len: usize,
}

impl FileBitSet {
    pub fn new(len: usize, governor: &ResourceGovernor) -> Result<Self, ResourceBudgetError> {
        let words_len = len.checked_add(63).map(|v| v / 64).ok_or(
            ResourceBudgetError::CapacityArithmeticOverflow {
                phase: "dependency-closure",
                resource: "bitset-length",
            },
        )?;
        let mut words = governor.budgeted_vec_with_capacity(
            words_len,
            CapacityClass::TransientWorking,
            "dependency-closure",
            "bitset-words",
        )?;
        words.try_resize(words_len, 0u64)?;
        Ok(Self { words, len })
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn contains(&self, index: usize) -> bool {
        index < self.len
            && self
                .words
                .get(index / 64)
                .is_some_and(|word| (word & (1u64 << (index % 64))) != 0)
    }

    pub fn set(&mut self, index: usize) -> bool {
        if index >= self.len {
            return false;
        }
        if let Some(word) = self.words.get_mut(index / 64) {
            let bit = 1u64 << (index % 64);
            let was_set = (*word & bit) != 0;
            *word |= bit;
            return !was_set;
        }
        false
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DependencyStoreInvariantError {
    #[error("reverse dependency mismatch between file {file} and target {target}")]
    ReverseDepMismatch { file: u32, target: u32 },
    #[error("explicit dependency self-loop at file {file}")]
    ExplicitSelfDependency { file: u32 },
    #[error("invalid {kind} group {index}: {reason}")]
    InvalidGroup { kind: &'static str, index: usize, reason: &'static str },
    #[error("invalid explicit CSR {name}: {reason}")]
    InvalidCsr { name: &'static str, reason: &'static str },
    #[error("invalid waiter table: {reason}")]
    InvalidWaiters { reason: &'static str },
}

#[derive(Debug, thiserror::Error)]
pub enum GenerationReconcileError {
    #[error(transparent)]
    Resource(#[from] ResourceBudgetError),
    #[error("generation canonical path input is not strictly sorted unique at index {index}")]
    NonCanonicalPathOrdering { index: usize },
    #[error(
        "generation file-count mismatch for {generation}: store={store}, reconciliation={reconciliation}"
    )]
    FileCountMismatch {
        generation: &'static str,
        store: u32,
        reconciliation: usize,
    },
    #[error("generation reconciliation namespace is inconsistent: {reason}")]
    InvalidNamespace { reason: &'static str },
    #[error("generation canonical-path binding mismatch for {generation} generation")]
    NamespaceBindingMismatch { generation: &'static str },
}

pub type CanonicalPathBinding = [u8; 32];

fn canonical_paths_fingerprint<'a>(
    paths: impl IntoIterator<Item = &'a str>,
) -> Result<(usize, CanonicalPathBinding), GenerationReconcileError> {
    let mut hasher = blake3::Hasher::new();
    let mut count = 0usize;
    let mut prev: Option<&str> = None;
    hasher.update(b"priornoesis-canonical-file-generation-v1");
    for path in paths {
        if let Some(prior) = prev {
            if prior >= path {
                return Err(GenerationReconcileError::NonCanonicalPathOrdering {
                    index: count.saturating_sub(1),
                });
            }
        }
        let len = u64::try_from(path.len()).map_err(|_| {
            ResourceBudgetError::CapacityArithmeticOverflow {
                phase: "generation-reconcile",
                resource: "canonical-path-length",
            }
        })?;
        hasher.update(&len.to_le_bytes());
        hasher.update(path.as_bytes());
        count = count
            .checked_add(1)
            .ok_or(ResourceBudgetError::CapacityArithmeticOverflow {
                phase: "generation-reconcile",
                resource: "canonical-path-count",
            })?;
        prev = Some(path);
    }
    let count_u64 =
        u64::try_from(count).map_err(|_| ResourceBudgetError::CapacityArithmeticOverflow {
            phase: "generation-reconcile",
            resource: "canonical-path-count",
        })?;
    hasher.update(&count_u64.to_le_bytes());
    Ok((count, *hasher.finalize().as_bytes()))
}

/// Explicit canonical-path reconciliation namespace for comparing two generation-scoped
/// numeric file-ID spaces. The shared numeric namespace is only a transient union of the
/// two sorted canonical path sequences; it is not persistent identity. Constructor-time
/// canonical-path bindings prevent accidental use with a same-count but wrong generation.
pub struct GenerationFileReconciliation {
    shared_count: usize,
    old_binding: CanonicalPathBinding,
    new_binding: CanonicalPathBinding,
    old_to_shared: BudgetedVec<u32>,
    new_to_shared: BudgetedVec<u32>,
}

impl GenerationFileReconciliation {
    pub fn from_sorted_canonical_paths(
        old_paths: &[&str],
        new_paths: &[&str],
        governor: &ResourceGovernor,
    ) -> Result<Self, GenerationReconcileError> {
        let (old_count, old_binding) = canonical_paths_fingerprint(old_paths.iter().copied())?;
        let (new_count, new_binding) = canonical_paths_fingerprint(new_paths.iter().copied())?;
        if old_count != old_paths.len() || new_count != new_paths.len() {
            return Err(GenerationReconcileError::InvalidNamespace {
                reason: "canonical path count mismatch",
            });
        }
        let mut old_to_shared = governor.budgeted_vec_with_capacity(
            old_paths.len(),
            CapacityClass::TransientWorking,
            "generation-reconcile",
            "old-to-shared",
        )?;
        let mut new_to_shared = governor.budgeted_vec_with_capacity(
            new_paths.len(),
            CapacityClass::TransientWorking,
            "generation-reconcile",
            "new-to-shared",
        )?;
        let mut oi = 0usize;
        let mut ni = 0usize;
        let mut shared = 0usize;
        while oi < old_paths.len() || ni < new_paths.len() {
            let take_old =
                ni >= new_paths.len() || (oi < old_paths.len() && old_paths[oi] < new_paths[ni]);
            let take_new =
                oi >= old_paths.len() || (ni < new_paths.len() && new_paths[ni] < old_paths[oi]);
            if take_old {
                old_to_shared.try_push(u32::try_from(shared).map_err(|_| {
                    ResourceBudgetError::CapacityExhausted {
                        kind: "generation-shared-file-id",
                        actual: shared as u64,
                        max: u64::from(u32::MAX),
                    }
                })?)?;
                oi += 1;
            } else if take_new {
                new_to_shared.try_push(u32::try_from(shared).map_err(|_| {
                    ResourceBudgetError::CapacityExhausted {
                        kind: "generation-shared-file-id",
                        actual: shared as u64,
                        max: u64::from(u32::MAX),
                    }
                })?)?;
                ni += 1;
            } else {
                old_to_shared.try_push(u32::try_from(shared).map_err(|_| {
                    ResourceBudgetError::CapacityExhausted {
                        kind: "generation-shared-file-id",
                        actual: shared as u64,
                        max: u64::from(u32::MAX),
                    }
                })?)?;
                new_to_shared.try_push(u32::try_from(shared).map_err(|_| {
                    ResourceBudgetError::CapacityExhausted {
                        kind: "generation-shared-file-id",
                        actual: shared as u64,
                        max: u64::from(u32::MAX),
                    }
                })?)?;
                oi += 1;
                ni += 1;
            }
            shared = shared
                .checked_add(1)
                .ok_or(ResourceBudgetError::CapacityExhausted {
                    kind: "generation-shared-file-count",
                    actual: u64::MAX,
                    max: u64::from(u32::MAX),
                })?;
        }
        if shared > u32::MAX as usize {
            return Err(ResourceBudgetError::CapacityExhausted {
                kind: "generation-shared-file-count",
                actual: shared as u64,
                max: u64::from(u32::MAX),
            }
            .into());
        }
        Ok(Self {
            shared_count: shared,
            old_binding,
            new_binding,
            old_to_shared,
            new_to_shared,
        })
    }

    pub fn shared_count(&self) -> usize {
        self.shared_count
    }
    pub fn old_binding(&self) -> CanonicalPathBinding {
        self.old_binding
    }
    pub fn new_binding(&self) -> CanonicalPathBinding {
        self.new_binding
    }
    pub fn old_len(&self) -> usize {
        self.old_to_shared.len()
    }
    pub fn new_len(&self) -> usize {
        self.new_to_shared.len()
    }
    pub fn old_to_shared(&self, id: CompactFileId) -> Option<u32> {
        self.old_to_shared.get(id.0 as usize).copied()
    }
    pub fn new_to_shared(&self, id: CompactFileId) -> Option<u32> {
        self.new_to_shared.get(id.0 as usize).copied()
    }
    pub fn shared_to_old(&self, shared: u32) -> Option<CompactFileId> {
        self.old_to_shared
            .as_slice()
            .binary_search(&shared)
            .ok()
            .map(|v| CompactFileId(v as u32))
    }
    pub fn shared_to_new(&self, shared: u32) -> Option<CompactFileId> {
        self.new_to_shared
            .as_slice()
            .binary_search(&shared)
            .ok()
            .map(|v| CompactFileId(v as u32))
    }

    pub fn surviving_new_file_bitset(
        &self,
        governor: &ResourceGovernor,
    ) -> Result<FileBitSet, GenerationReconcileError> {
        let mut out = FileBitSet::new(self.shared_count, governor)?;
        for shared in self.new_to_shared.as_slice() {
            out.set(*shared as usize);
        }
        Ok(out)
    }
}

pub(crate) struct WaiterWriter {
    keys: BudgetedVec<StringId>,
    offsets: BudgetedVec<u32>,
    members: BudgetedVec<CompactFileId>,
}

fn waiter_capacity_overflow() -> ResourceBudgetError {
    ResourceBudgetError::CapacityArithmeticOverflow {
        phase: "dependency-store",
        resource: "waiter-replacement",
    }
}

impl WaiterWriter {
    pub(crate) fn begin(&mut self, key: StringId) -> Result<(), ResourceBudgetError> {
        let offset = u32::try_from(self.members.len()).map_err(|_| waiter_capacity_overflow())?;
        self.keys.try_push(key)?;
        self.offsets.try_push(offset)
    }

    pub(crate) fn push(&mut self, file: CompactFileId) -> Result<(), ResourceBudgetError> {
        self.members.try_push(file)
    }
}

pub struct DependencyStore {
    pub file_count: u32,
    pub java_groups: BudgetedVec<JavaPkgGroupRec>,
    pub java_members: BudgetedVec<CompactFileId>,
    pub file_to_java_group: BudgetedVec<(u32, u8)>,
    pub go_groups: BudgetedVec<GoPkgGroupRec>,
    pub go_members: BudgetedVec<CompactFileId>,
    pub file_to_go_group: BudgetedVec<(u32, u8)>,
    pub kt_taint_groups: Option<KtTaintGroupTable>,
    pub fwd_offsets: BudgetedVec<u32>,
    pub fwd_targets: BudgetedVec<CompactFileId>,
    pub rev_offsets: BudgetedVec<u32>,
    pub rev_sources: BudgetedVec<CompactFileId>,
    pub empty_fwd_present_bits: BudgetedVec<u64>,
    pub empty_rev_present_bits: BudgetedVec<u64>,
    pub waiter_keys: BudgetedVec<StringId>,
    pub waiter_offsets: BudgetedVec<u32>,
    pub waiting_files: BudgetedVec<CompactFileId>,
    generation_binding: Option<CanonicalPathBinding>,
    governor: ResourceGovernor,
}

fn bit_present(bits: &BudgetedVec<u64>, index: usize) -> bool {
    bits.get(index / 64)
        .is_some_and(|word| (word & (1u64 << (index % 64))) != 0)
}

fn set_bit(bits: &mut BudgetedVec<u64>, index: usize) {
    if let Some(word) = bits.get_mut(index / 64) {
        *word |= 1u64 << (index % 64);
    }
}

fn sorted_unique_in_bounds(files: &[CompactFileId], file_count: u32) -> bool {
    let mut prev = None;
    for file in files {
        if file.0 >= file_count {
            return false;
        }
        if prev == Some(*file) {
            return false;
        }
        if prev.is_some_and(|p| p > *file) {
            return false;
        }
        prev = Some(*file);
    }
    true
}

fn disjoint_sorted(a: &[CompactFileId], b: &[CompactFileId]) -> bool {
    let mut ai = 0;
    let mut bi = 0;
    while ai < a.len() && bi < b.len() {
        if a[ai] == b[bi] {
            return false;
        }
        if a[ai] < b[bi] {
            ai += 1;
        } else {
            bi += 1;
        }
    }
    true
}

fn explicit_range<'a>(
    offsets: &BudgetedVec<u32>,
    values: &'a BudgetedVec<CompactFileId>,
    file: CompactFileId,
) -> &'a [CompactFileId] {
    let idx = file.0 as usize;
    let Some(start) = offsets.get(idx).copied() else {
        return &[];
    };
    let Some(end) = offsets.get(idx + 1).copied() else {
        return &[];
    };
    values
        .as_slice()
        .get(start as usize..end as usize)
        .unwrap_or(&[])
}

fn members<'a>(
    members: &'a BudgetedVec<CompactFileId>,
    offset: u32,
    len: u32,
) -> &'a [CompactFileId] {
    members
        .as_slice()
        .get(offset as usize..offset as usize + len as usize)
        .unwrap_or(&[])
}

fn for_each_union3(
    explicit: &[CompactFileId],
    group_a: &[CompactFileId],
    group_b: &[CompactFileId],
    exclude: CompactFileId,
    max_yield: usize,
    visitor: &mut impl FnMut(CompactFileId) -> bool,
) -> usize {
    if max_yield == 0 {
        return 0;
    }
    let mut emitted = 0usize;
    let mut ei = 0usize;
    let mut ai = 0usize;
    let mut bi = 0usize;
    let mut last: Option<CompactFileId> = None;
    loop {
        let mut best: Option<CompactFileId> = None;
        for (slice, idx) in [(explicit, ei), (group_a, ai), (group_b, bi)] {
            if let Some(v) = slice.get(idx).copied() {
                best = Some(best.map_or(v, |b| b.min(v)));
            }
        }
        let Some(cur) = best else { break };
        while ei < explicit.len() && explicit[ei] == cur {
            ei += 1;
        }
        while ai < group_a.len() && group_a[ai] == cur {
            ai += 1;
        }
        while bi < group_b.len() && group_b[bi] == cur {
            bi += 1;
        }
        if cur == exclude || last == Some(cur) {
            continue;
        }
        last = Some(cur);
        if !visitor(cur) {
            break;
        }
        emitted += 1;
        if emitted >= max_yield {
            break;
        }
    }
    emitted
}

fn build_csr(
    file_count: u32,
    pairs: &[(CompactFileId, CompactFileId)],
    governor: &ResourceGovernor,
) -> Result<(BudgetedVec<u32>, BudgetedVec<CompactFileId>), ResourceBudgetError> {
    let mut prev: Option<(CompactFileId, CompactFileId)> = None;
    for (src, dst) in pairs {
        if src.0 >= file_count || dst.0 >= file_count {
            return Err(ResourceBudgetError::CapacityExhausted {
                kind: "dependency-file-id",
                actual: src.0.max(dst.0) as u64,
                max: u64::from(file_count),
            });
        }
        if prev.is_some_and(|p| p >= (*src, *dst)) {
            return Err(ResourceBudgetError::CapacityExhausted {
                kind: "dependency-pairs-not-sorted-unique",
                actual: pairs.len() as u64,
                max: 0,
            });
        }
        prev = Some((*src, *dst));
    }
    let mut offsets = governor.budgeted_vec_with_capacity(
        file_count as usize + 1,
        CapacityClass::PersistentGraph,
        "dependency-store",
        "dependency-csr-offsets",
    )?;
    offsets.try_resize(file_count as usize + 1, 0u32)?;
    for (src, _) in pairs {
        let idx = src.0 as usize + 1;
        if let Some(v) = offsets.get_mut(idx) {
            *v = v.checked_add(1).ok_or(ResourceBudgetError::CapacityExhausted {
                kind: "dependency-csr-degree",
                actual: u64::from(*v) + 1,
                max: u64::from(u32::MAX),
            })?;
        }
    }
    for idx in 1..offsets.len() {
        let prior = offsets.as_slice()[idx - 1];
        if let Some(v) = offsets.get_mut(idx) {
            *v = v.checked_add(prior).ok_or(ResourceBudgetError::CapacityExhausted {
                kind: "dependency-csr-offset",
                actual: u64::from(*v) + u64::from(prior),
                max: u64::from(u32::MAX),
            })?;
        }
    }
    let mut targets = governor.budgeted_vec_with_capacity(
        pairs.len(),
        CapacityClass::PersistentGraph,
        "dependency-store",
        "dependency-csr-targets",
    )?;
    for (_, dst) in pairs {
        targets.try_push(*dst)?;
    }
    Ok((offsets, targets))
}

impl DependencyStore {
    pub fn new(file_count: u32, governor: &ResourceGovernor) -> Result<Self, ResourceBudgetError> {
        let bit_words = (file_count as usize + 63) / 64;
        let mut file_to_java_group = governor.budgeted_vec_with_capacity(
            file_count as usize,
            CapacityClass::PersistentGraph,
            "dependency-store",
            "java-file-group-index",
        )?;
        file_to_java_group.try_resize(file_count as usize, (0u32, 0u8))?;
        let mut file_to_go_group = governor.budgeted_vec_with_capacity(
            file_count as usize,
            CapacityClass::PersistentGraph,
            "dependency-store",
            "go-file-group-index",
        )?;
        file_to_go_group.try_resize(file_count as usize, (0u32, 0u8))?;
        let mut fwd_offsets = governor.budgeted_vec_with_capacity(
            file_count as usize + 1,
            CapacityClass::PersistentGraph,
            "dependency-store",
            "dependency-forward-offsets",
        )?;
        fwd_offsets.try_resize(file_count as usize + 1, 0u32)?;
        let mut rev_offsets = governor.budgeted_vec_with_capacity(
            file_count as usize + 1,
            CapacityClass::PersistentGraph,
            "dependency-store",
            "dependency-reverse-offsets",
        )?;
        rev_offsets.try_resize(file_count as usize + 1, 0u32)?;
        let mut empty_fwd_present_bits = governor.budgeted_vec_with_capacity(
            bit_words,
            CapacityClass::PersistentGraph,
            "dependency-store",
            "empty-forward-bits",
        )?;
        empty_fwd_present_bits.try_resize(bit_words, 0u64)?;
        let mut empty_rev_present_bits = governor.budgeted_vec_with_capacity(
            bit_words,
            CapacityClass::PersistentGraph,
            "dependency-store",
            "empty-reverse-bits",
        )?;
        empty_rev_present_bits.try_resize(bit_words, 0u64)?;
        let mut waiter_offsets = governor.budgeted_vec_with_capacity(
            1,
            CapacityClass::PersistentGraph,
            "dependency-store",
            "waiter-offsets",
        )?;
        waiter_offsets.try_resize(1, 0u32)?;
        Ok(Self {
            file_count,
            java_groups: governor.budgeted_vec(
                CapacityClass::PersistentGraph,
                "dependency-store",
                "java-groups",
            )?,
            java_members: governor.budgeted_vec(
                CapacityClass::PersistentGraph,
                "dependency-store",
                "java-group-members",
            )?,
            file_to_java_group,
            go_groups: governor.budgeted_vec(
                CapacityClass::PersistentGraph,
                "dependency-store",
                "go-groups",
            )?,
            go_members: governor.budgeted_vec(
                CapacityClass::PersistentGraph,
                "dependency-store",
                "go-group-members",
            )?,
            file_to_go_group,
            kt_taint_groups: None,
            fwd_offsets,
            fwd_targets: governor.budgeted_vec(
                CapacityClass::PersistentGraph,
                "dependency-store",
                "dependency-forward-targets",
            )?,
            rev_offsets,
            rev_sources: governor.budgeted_vec(
                CapacityClass::PersistentGraph,
                "dependency-store",
                "dependency-reverse-sources",
            )?,
            empty_fwd_present_bits,
            empty_rev_present_bits,
            waiter_keys: governor.budgeted_vec(
                CapacityClass::PersistentGraph,
                "dependency-store",
                "waiter-keys",
            )?,
            waiter_offsets,
            waiting_files: governor.budgeted_vec(
                CapacityClass::PersistentGraph,
                "dependency-store",
                "waiting-files",
            )?,
            generation_binding: None,
            governor: governor.clone(),
        })
    }

    /// Construct a dependency store explicitly bound to the exact sorted canonical path
    /// sequence for its generation. Cross-generation closure accepts only a reconciliation
    /// whose independently computed path binding matches this constructor-time binding.
    pub fn new_for_canonical_paths<'a>(
        paths: impl IntoIterator<Item = &'a str>,
        governor: &ResourceGovernor,
    ) -> Result<Self, GenerationReconcileError> {
        let (count, binding) = canonical_paths_fingerprint(paths)?;
        let file_count =
            u32::try_from(count).map_err(|_| ResourceBudgetError::CapacityExhausted {
                kind: "generation-file-count",
                actual: count as u64,
                max: u64::from(u32::MAX),
            })?;
        let mut out = Self::new(file_count, governor)?;
        out.generation_binding = Some(binding);
        Ok(out)
    }

    pub fn generation_binding(&self) -> Option<CanonicalPathBinding> {
        self.generation_binding
    }

    pub fn replace_explicit(
        &mut self,
        fwd_pairs: &[(CompactFileId, CompactFileId)],
        rev_pairs: &[(CompactFileId, CompactFileId)],
        empty_fwd: &[CompactFileId],
        empty_rev: &[CompactFileId],
    ) -> Result<(), ResourceBudgetError> {
        if !sorted_unique_in_bounds(empty_fwd, self.file_count)
            || !sorted_unique_in_bounds(empty_rev, self.file_count)
        {
            return Err(ResourceBudgetError::CapacityExhausted {
                kind: "dependency-empty-key-invalid",
                actual: 1,
                max: 0,
            });
        }
        let (mut new_fwd_offsets, mut new_fwd_targets) =
            build_csr(self.file_count, fwd_pairs, &self.governor)?;
        let (mut new_rev_offsets, mut new_rev_sources) =
            build_csr(self.file_count, rev_pairs, &self.governor)?;
        std::mem::swap(&mut self.fwd_offsets, &mut new_fwd_offsets);
        std::mem::swap(&mut self.fwd_targets, &mut new_fwd_targets);
        std::mem::swap(&mut self.rev_offsets, &mut new_rev_offsets);
        std::mem::swap(&mut self.rev_sources, &mut new_rev_sources);
        for word in self.empty_fwd_present_bits.as_mut_slice() {
            *word = 0;
        }
        for word in self.empty_rev_present_bits.as_mut_slice() {
            *word = 0;
        }
        for file in empty_fwd {
            set_bit(&mut self.empty_fwd_present_bits, file.0 as usize);
        }
        for file in empty_rev {
            set_bit(&mut self.empty_rev_present_bits, file.0 as usize);
        }
        Ok(())
    }

    pub fn replace_waiters(
        &mut self,
        waiters: &[(StringId, Vec<CompactFileId>)],
    ) -> Result<(), ResourceBudgetError> {
        for (_, files) in waiters {
            if !sorted_unique_in_bounds(files, self.file_count) {
                return Err(ResourceBudgetError::CapacityExhausted {
                    kind: "waiter-files-invalid",
                    actual: 1,
                    max: 0,
                });
            }
        }
        let total_files = waiters.iter().try_fold(0usize, |count, (_, files)| {
            count.checked_add(files.len()).ok_or(waiter_capacity_overflow())
        })?;
        self.replace_waiters_with(waiters.len(), total_files, |writer| {
            for (key, files) in waiters {
                writer.begin(*key)?;
                for file in files {
                    writer.push(*file)?;
                }
            }
            Ok(())
        })
    }

    /// Reserve the replacement while the existing dependency table is still owned.
    /// The writer receives already ordered memberships from the overlay adapter.
    pub(crate) fn replace_waiters_with<E: From<ResourceBudgetError>>(
        &mut self,
        key_count: usize,
        membership_count: usize,
        write: impl FnOnce(&mut WaiterWriter) -> Result<(), E>,
    ) -> Result<(), E> {
        let offset_count = key_count.checked_add(1).ok_or(waiter_capacity_overflow())?;
        u32::try_from(membership_count).map_err(|_| waiter_capacity_overflow())?;
        let governor = &self.governor;
        let mut writer = WaiterWriter {
            keys: governor.budgeted_vec_with_capacity(
                key_count, CapacityClass::PersistentGraph, "dependency-store", "waiter-keys-replacement",
            )?,
            offsets: governor.budgeted_vec_with_capacity(
                offset_count, CapacityClass::PersistentGraph, "dependency-store", "waiter-offsets-replacement",
            )?,
            members: governor.budgeted_vec_with_capacity(
                membership_count, CapacityClass::PersistentGraph, "dependency-store", "waiting-files-replacement",
            )?,
        };
        write(&mut writer)?;
        if writer.keys.len() != key_count || writer.members.len() != membership_count {
            return Err(ResourceBudgetError::CapacityExhausted {
                kind: "waiter-replacement-cardinality",
                actual: writer.members.len() as u64,
                max: membership_count as u64,
            }.into());
        }
        writer.offsets.try_push(membership_count as u32)?;
        std::mem::swap(&mut self.waiter_keys, &mut writer.keys);
        std::mem::swap(&mut self.waiter_offsets, &mut writer.offsets);
        std::mem::swap(&mut self.waiting_files, &mut writer.members);
        Ok(())
    }

    pub fn install_java_group(
        &mut self,
        module_root: StringId,
        declared_package: StringId,
        providers: &[CompactFileId],
        consumer_only: &[CompactFileId],
    ) -> Result<(), ResourceBudgetError> {
        if !sorted_unique_in_bounds(providers, self.file_count)
            || !sorted_unique_in_bounds(consumer_only, self.file_count)
            || !disjoint_sorted(providers, consumer_only)
        {
            return Err(ResourceBudgetError::CapacityExhausted {
                kind: "java-group-members-invalid",
                actual: 1,
                max: 0,
            });
        }
        for file in providers.iter().chain(consumer_only.iter()) {
            if self.file_to_java_group.as_slice()[file.0 as usize].0 != 0 {
                return Err(ResourceBudgetError::CapacityExhausted {
                    kind: "java-file-already-in-group",
                    actual: file.0 as u64,
                    max: u64::from(self.file_count),
                });
            }
        }
        if self.java_groups.as_slice().iter().any(|g| g.module_root == module_root && g.declared_package == declared_package) {
            return Err(ResourceBudgetError::CapacityExhausted {
                kind: "java-group-duplicate-key",
                actual: 1,
                max: 0,
            });
        }
        let member_base = self.java_members.len();
        let provider_offset = member_base as u32;
        if let Err(e) = self.java_members.try_extend_from_slice(providers) {
            self.java_members.truncate(member_base);
            return Err(e);
        }
        let consumer_offset = self.java_members.len() as u32;
        if let Err(e) = self.java_members.try_extend_from_slice(consumer_only) {
            self.java_members.truncate(member_base);
            return Err(e);
        }
        let rec = JavaPkgGroupRec {
            module_root,
            declared_package,
            providers_offset: provider_offset,
            providers_len: providers.len() as u32,
            consumer_only_offset: consumer_offset,
            consumer_only_len: consumer_only.len() as u32,
        };
        let group_index = self.java_groups.len() as u32;
        if let Err(e) = self.java_groups.try_push(rec) {
            self.java_members.truncate(member_base);
            return Err(e);
        }
        for file in providers {
            self.file_to_java_group.as_mut_slice()[file.0 as usize] =
                (group_index + 1, JAVA_ROLE_PROVIDER);
        }
        for file in consumer_only {
            self.file_to_java_group.as_mut_slice()[file.0 as usize] =
                (group_index + 1, JAVA_ROLE_CONSUMER_ONLY);
        }
        Ok(())
    }

    pub fn install_go_group(
        &mut self,
        rel_dir: StringId,
        declared_package: StringId,
        non_test: &[CompactFileId],
        white_box: &[CompactFileId],
        black_box: &[CompactFileId],
    ) -> Result<(), ResourceBudgetError> {
        if !sorted_unique_in_bounds(non_test, self.file_count)
            || !sorted_unique_in_bounds(white_box, self.file_count)
            || !sorted_unique_in_bounds(black_box, self.file_count)
            || !disjoint_sorted(non_test, white_box)
            || !disjoint_sorted(non_test, black_box)
            || !disjoint_sorted(white_box, black_box)
        {
            return Err(ResourceBudgetError::CapacityExhausted {
                kind: "go-group-members-invalid",
                actual: 1,
                max: 0,
            });
        }
        for file in non_test.iter().chain(white_box.iter()).chain(black_box.iter()) {
            if self.file_to_go_group.as_slice()[file.0 as usize].0 != 0 {
                return Err(ResourceBudgetError::CapacityExhausted {
                    kind: "go-file-already-in-group",
                    actual: file.0 as u64,
                    max: u64::from(self.file_count),
                });
            }
        }
        if self.go_groups.as_slice().iter().any(|g| g.rel_dir == rel_dir && g.declared_package == declared_package) {
            return Err(ResourceBudgetError::CapacityExhausted {
                kind: "go-group-duplicate-key",
                actual: 1,
                max: 0,
            });
        }
        let member_base = self.go_members.len();
        let non_test_offset = member_base as u32;
        if let Err(e) = self.go_members.try_extend_from_slice(non_test) {
            self.go_members.truncate(member_base);
            return Err(e);
        }
        let white_offset = self.go_members.len() as u32;
        if let Err(e) = self.go_members.try_extend_from_slice(white_box) {
            self.go_members.truncate(member_base);
            return Err(e);
        }
        let black_offset = self.go_members.len() as u32;
        if let Err(e) = self.go_members.try_extend_from_slice(black_box) {
            self.go_members.truncate(member_base);
            return Err(e);
        }
        let rec = GoPkgGroupRec {
            rel_dir,
            declared_package,
            non_test_offset,
            non_test_len: non_test.len() as u32,
            white_box_offset: white_offset,
            white_box_len: white_box.len() as u32,
            black_box_offset: black_offset,
            black_box_len: black_box.len() as u32,
        };
        let group_index = self.go_groups.len() as u32;
        if let Err(e) = self.go_groups.try_push(rec) {
            self.go_members.truncate(member_base);
            return Err(e);
        }
        for file in non_test {
            self.file_to_go_group.as_mut_slice()[file.0 as usize] =
                (group_index + 1, GO_ROLE_NON_TEST);
        }
        for file in white_box {
            self.file_to_go_group.as_mut_slice()[file.0 as usize] =
                (group_index + 1, GO_ROLE_WHITE_BOX);
        }
        for file in black_box {
            self.file_to_go_group.as_mut_slice()[file.0 as usize] =
                (group_index + 1, GO_ROLE_BLACK_BOX);
        }
        Ok(())
    }

    fn java_group_for(&self, file: CompactFileId) -> (Option<&JavaPkgGroupRec>, u8) {
        let Some((idx_plus_one, role)) = self
            .file_to_java_group
            .get(file.0 as usize)
            .copied()
        else {
            return (None, JAVA_ROLE_NONE);
        };
        if idx_plus_one == 0 {
            return (None, JAVA_ROLE_NONE);
        }
        (
            self.java_groups.get((idx_plus_one - 1) as usize),
            role,
        )
    }

    fn go_group_for(&self, file: CompactFileId) -> (Option<&GoPkgGroupRec>, u8) {
        let Some((idx_plus_one, role)) = self
            .file_to_go_group
            .get(file.0 as usize)
            .copied()
        else {
            return (None, GO_ROLE_NONE);
        };
        if idx_plus_one == 0 {
            return (None, GO_ROLE_NONE);
        }
        (self.go_groups.get((idx_plus_one - 1) as usize), role)
    }

    pub fn for_each_forward_dep_bounded(
        &self,
        file: CompactFileId,
        max_yield: usize,
        mut visitor: impl FnMut(CompactFileId) -> bool,
    ) -> usize {
        if file.0 >= self.file_count {
            return 0;
        }
        let explicit = explicit_range(&self.fwd_offsets, &self.fwd_targets, file);
        let (mut group_a, mut group_b): (&[CompactFileId], &[CompactFileId]) = (&[], &[]);
        let (java_group, java_role) = self.java_group_for(file);
        if let Some(group) = java_group {
            if java_role == JAVA_ROLE_PROVIDER || java_role == JAVA_ROLE_CONSUMER_ONLY {
                group_a = members(
                    &self.java_members,
                    group.providers_offset,
                    group.providers_len,
                );
            }
        }
        let (go_group, go_role) = self.go_group_for(file);
        if let Some(group) = go_group {
            match go_role {
                GO_ROLE_NON_TEST => {
                    group_b = members(
                        &self.go_members,
                        group.non_test_offset,
                        group.non_test_len,
                    );
                }
                GO_ROLE_WHITE_BOX => {
                    group_a = members(
                        &self.go_members,
                        group.non_test_offset,
                        group.non_test_len,
                    );
                    group_b = members(
                        &self.go_members,
                        group.white_box_offset,
                        group.white_box_len,
                    );
                }
                GO_ROLE_BLACK_BOX => {
                    group_b = members(
                        &self.go_members,
                        group.black_box_offset,
                        group.black_box_len,
                    );
                }
                _ => {}
            }
        }
        for_each_union3(explicit, group_a, group_b, file, max_yield, &mut visitor)
    }

    pub fn for_each_reverse_dep_bounded(
        &self,
        file: CompactFileId,
        max_yield: usize,
        mut visitor: impl FnMut(CompactFileId) -> bool,
    ) -> usize {
        if file.0 >= self.file_count {
            return 0;
        }
        let explicit = explicit_range(&self.rev_offsets, &self.rev_sources, file);
        let (mut group_a, mut group_b): (&[CompactFileId], &[CompactFileId]) = (&[], &[]);
        let (java_group, java_role) = self.java_group_for(file);
        if let Some(group) = java_group {
            if java_role == JAVA_ROLE_PROVIDER {
                group_a = members(
                    &self.java_members,
                    group.providers_offset,
                    group.providers_len,
                );
                group_b = members(
                    &self.java_members,
                    group.consumer_only_offset,
                    group.consumer_only_len,
                );
            }
        }
        let (go_group, go_role) = self.go_group_for(file);
        if let Some(group) = go_group {
            match go_role {
                GO_ROLE_NON_TEST => {
                    group_a = members(
                        &self.go_members,
                        group.non_test_offset,
                        group.non_test_len,
                    );
                    group_b = members(
                        &self.go_members,
                        group.white_box_offset,
                        group.white_box_len,
                    );
                }
                GO_ROLE_WHITE_BOX => {
                    group_b = members(
                        &self.go_members,
                        group.white_box_offset,
                        group.white_box_len,
                    );
                }
                GO_ROLE_BLACK_BOX => {
                    group_b = members(
                        &self.go_members,
                        group.black_box_offset,
                        group.black_box_len,
                    );
                }
                _ => {}
            }
        }
        for_each_union3(explicit, group_a, group_b, file, max_yield, &mut visitor)
    }

    pub fn has_explicit_empty_forward(&self, file: CompactFileId) -> bool {
        bit_present(&self.empty_fwd_present_bits, file.0 as usize)
    }

    pub fn has_explicit_empty_reverse(&self, file: CompactFileId) -> bool {
        bit_present(&self.empty_rev_present_bits, file.0 as usize)
    }

    pub fn waiters_for_key(&self, key: StringId) -> &[CompactFileId] {
        for idx in 0..self.waiter_keys.len() {
            if self.waiter_keys.as_slice()[idx] == key {
                let start = self.waiter_offsets.as_slice()[idx] as usize;
                let end = self.waiter_offsets.as_slice()[idx + 1] as usize;
                return self
                    .waiting_files
                    .as_slice()
                    .get(start..end)
                    .unwrap_or(&[]);
            }
        }
        &[]
    }

    fn validate_csr_shape(
        &self,
        offsets: &BudgetedVec<u32>,
        values: &BudgetedVec<CompactFileId>,
        name: &'static str,
    ) -> Result<(), DependencyStoreInvariantError> {
        if offsets.len() != self.file_count as usize + 1 {
            return Err(DependencyStoreInvariantError::InvalidCsr { name, reason: "offset length mismatch" });
        }
        if offsets.as_slice().first().copied() != Some(0) {
            return Err(DependencyStoreInvariantError::InvalidCsr { name, reason: "nonzero first offset" });
        }
        let mut prev = 0u32;
        for off in offsets.as_slice() {
            if *off < prev || *off as usize > values.len() {
                return Err(DependencyStoreInvariantError::InvalidCsr { name, reason: "nonmonotonic or out-of-range offset" });
            }
            prev = *off;
        }
        if offsets.as_slice().last().copied() != Some(values.len() as u32) {
            return Err(DependencyStoreInvariantError::InvalidCsr { name, reason: "final offset does not equal value count" });
        }
        for value in values.as_slice() {
            if value.0 >= self.file_count {
                return Err(DependencyStoreInvariantError::InvalidCsr { name, reason: "file ID out of bounds" });
            }
        }
        // CSR rows are the canonical sorted-unique relation slices built by `build_csr`;
        // logical consumers binary-search them, so unsorted or duplicated rows are
        // representation faults regardless of symmetry.
        for row in 0..self.file_count as usize {
            let start = offsets.as_slice()[row] as usize;
            let end = offsets.as_slice()[row + 1] as usize;
            let slice = &values.as_slice()[start..end];
            if slice.windows(2).any(|w| w[0] >= w[1]) {
                return Err(DependencyStoreInvariantError::InvalidCsr { name, reason: "row values not strictly increasing" });
            }
        }
        Ok(())
    }

    /// Validate compressed dependency invariants without materializing logical group pairs.
    /// Explicit forward/reverse CSR consistency is checked directly. Group checks validate
    /// keys, roles, membership arrays, disjointness, offsets and back-references structurally;
    /// they intentionally do not enumerate the Cartesian pairwise expansion of dense groups.
    pub fn validate_symmetry(&self) -> Result<(), DependencyStoreInvariantError> {
        self.validate_csr_shapes()?;
        self.validate_explicit_symmetry()?;
        self.validate_groups_and_waiters()
    }

    /// Validate only representation structure (CSR shape, group membership/back-references,
    /// waiter tables), without explicit-pair symmetry. Logical union symmetry is the
    /// caller's responsibility; direct consumers use this first because CSR/group traversal
    /// is undefined when the representation itself is malformed.
    pub fn validate_structure(&self) -> Result<(), DependencyStoreInvariantError> {
        self.validate_csr_shapes()?;
        self.validate_groups_and_waiters()
    }

    fn validate_csr_shapes(&self) -> Result<(), DependencyStoreInvariantError> {
        self.validate_csr_shape(&self.fwd_offsets, &self.fwd_targets, "forward")?;
        self.validate_csr_shape(&self.rev_offsets, &self.rev_sources, "reverse")
    }

    fn validate_explicit_symmetry(&self) -> Result<(), DependencyStoreInvariantError> {
        for file in 0..self.file_count {
            let file_id = CompactFileId(file);
            for dep in explicit_range(&self.fwd_offsets, &self.fwd_targets, file_id) {
                if *dep == file_id {
                    return Err(DependencyStoreInvariantError::ExplicitSelfDependency { file });
                }
                if !explicit_range(&self.rev_offsets, &self.rev_sources, *dep).contains(&file_id) {
                    return Err(DependencyStoreInvariantError::ReverseDepMismatch { file, target: dep.0 });
                }
            }
            for src in explicit_range(&self.rev_offsets, &self.rev_sources, file_id) {
                if !explicit_range(&self.fwd_offsets, &self.fwd_targets, *src).contains(&file_id) {
                    return Err(DependencyStoreInvariantError::ReverseDepMismatch { file: src.0, target: file });
                }
            }
        }
        Ok(())
    }

    fn validate_groups_and_waiters(&self) -> Result<(), DependencyStoreInvariantError> {
        for (idx, group) in self.java_groups.as_slice().iter().enumerate() {
            let providers = members(&self.java_members, group.providers_offset, group.providers_len);
            let consumers = members(&self.java_members, group.consumer_only_offset, group.consumer_only_len);
            let end = (group.consumer_only_offset as usize).checked_add(group.consumer_only_len as usize);
            if end.is_none_or(|e| e > self.java_members.len())
                || (group.providers_offset as usize).checked_add(group.providers_len as usize).is_none_or(|e| e > self.java_members.len())
                || group.providers_offset > group.consumer_only_offset
            {
                return Err(DependencyStoreInvariantError::InvalidGroup { kind: "java", index: idx, reason: "member range out of bounds" });
            }
            if providers.is_empty() {
                return Err(DependencyStoreInvariantError::InvalidGroup { kind: "java", index: idx, reason: "empty provider set" });
            }
            if !sorted_unique_in_bounds(providers, self.file_count)
                || !sorted_unique_in_bounds(consumers, self.file_count)
                || !disjoint_sorted(providers, consumers)
            {
                return Err(DependencyStoreInvariantError::InvalidGroup { kind: "java", index: idx, reason: "members not sorted unique disjoint" });
            }
            for prior in self.java_groups.as_slice()[..idx].iter() {
                if prior.module_root == group.module_root && prior.declared_package == group.declared_package {
                    return Err(DependencyStoreInvariantError::InvalidGroup { kind: "java", index: idx, reason: "duplicate package/module-root key" });
                }
            }
            for file in providers {
                if self.file_to_java_group.as_slice()[file.0 as usize] != (idx as u32 + 1, JAVA_ROLE_PROVIDER) {
                    return Err(DependencyStoreInvariantError::InvalidGroup { kind: "java", index: idx, reason: "provider back-reference mismatch" });
                }
            }
            for file in consumers {
                if self.file_to_java_group.as_slice()[file.0 as usize] != (idx as u32 + 1, JAVA_ROLE_CONSUMER_ONLY) {
                    return Err(DependencyStoreInvariantError::InvalidGroup { kind: "java", index: idx, reason: "consumer-only back-reference mismatch" });
                }
            }
        }
        for (idx, group) in self.go_groups.as_slice().iter().enumerate() {
            let non_test = members(&self.go_members, group.non_test_offset, group.non_test_len);
            let white = members(&self.go_members, group.white_box_offset, group.white_box_len);
            let black = members(&self.go_members, group.black_box_offset, group.black_box_len);
            let black_end = (group.black_box_offset as usize).checked_add(group.black_box_len as usize);
            if black_end.is_none_or(|e| e > self.go_members.len())
                || (group.non_test_offset as usize).checked_add(group.non_test_len as usize).is_none_or(|e| e > self.go_members.len())
                || (group.white_box_offset as usize).checked_add(group.white_box_len as usize).is_none_or(|e| e > self.go_members.len())
                || group.non_test_offset > group.white_box_offset
                || group.white_box_offset > group.black_box_offset
            {
                return Err(DependencyStoreInvariantError::InvalidGroup { kind: "go", index: idx, reason: "member range out of bounds" });
            }
            if non_test.is_empty() && white.is_empty() && black.is_empty() {
                return Err(DependencyStoreInvariantError::InvalidGroup { kind: "go", index: idx, reason: "empty group" });
            }
            if !sorted_unique_in_bounds(non_test, self.file_count)
                || !sorted_unique_in_bounds(white, self.file_count)
                || !sorted_unique_in_bounds(black, self.file_count)
                || !disjoint_sorted(non_test, white)
                || !disjoint_sorted(non_test, black)
                || !disjoint_sorted(white, black)
            {
                return Err(DependencyStoreInvariantError::InvalidGroup { kind: "go", index: idx, reason: "members not sorted unique disjoint" });
            }
            for prior in self.go_groups.as_slice()[..idx].iter() {
                if prior.rel_dir == group.rel_dir && prior.declared_package == group.declared_package {
                    return Err(DependencyStoreInvariantError::InvalidGroup { kind: "go", index: idx, reason: "duplicate directory/package key" });
                }
            }
            for (slice, role, role_name) in [
                (non_test, GO_ROLE_NON_TEST, "non-test"),
                (white, GO_ROLE_WHITE_BOX, "white-box"),
                (black, GO_ROLE_BLACK_BOX, "black-box"),
            ] {
                for file in slice {
                    if self.file_to_go_group.as_slice()[file.0 as usize] != (idx as u32 + 1, role) {
                        return Err(DependencyStoreInvariantError::InvalidGroup { kind: "go", index: idx, reason: role_name });
                    }
                }
            }
        }
        if self.waiter_offsets.len() != self.waiter_keys.len() + 1
            || self.waiter_offsets.as_slice().first().copied() != Some(0)
            || self.waiter_offsets.as_slice().last().copied() != Some(self.waiting_files.len() as u32)
        {
            return Err(DependencyStoreInvariantError::InvalidWaiters { reason: "offset shape mismatch" });
        }
        for idx in 0..self.waiter_keys.len() {
            if self.waiter_offsets.as_slice()[idx] > self.waiter_offsets.as_slice()[idx + 1] {
                return Err(DependencyStoreInvariantError::InvalidWaiters { reason: "nonmonotonic offsets" });
            }
            let start = self.waiter_offsets.as_slice()[idx] as usize;
            let end = self.waiter_offsets.as_slice()[idx + 1] as usize;
            let files = self.waiting_files.as_slice().get(start..end).ok_or(DependencyStoreInvariantError::InvalidWaiters { reason: "range out of bounds" })?;
            if !sorted_unique_in_bounds(files, self.file_count) {
                return Err(DependencyStoreInvariantError::InvalidWaiters { reason: "files not sorted unique in bounds" });
            }
        }
        Ok(())
    }

    /// Explicit forward CSR row for `file` (empty when `file` is out of bounds).
    /// Rows are sorted-unique only after `validate_structure` passes.
    pub fn explicit_forward_deps(&self, file: CompactFileId) -> &[CompactFileId] {
        explicit_range(&self.fwd_offsets, &self.fwd_targets, file)
    }

    /// Explicit reverse CSR row for `file` (empty when `file` is out of bounds).
    /// Rows are sorted-unique only after `validate_structure` passes.
    pub fn explicit_reverse_deps(&self, file: CompactFileId) -> &[CompactFileId] {
        explicit_range(&self.rev_offsets, &self.rev_sources, file)
    }

    fn forward_group_slices(&self, file: CompactFileId) -> (&[CompactFileId], &[CompactFileId]) {
        let (mut group_a, mut group_b): (&[CompactFileId], &[CompactFileId]) = (&[], &[]);
        let (java_group, java_role) = self.java_group_for(file);
        if let Some(group) = java_group {
            if java_role == JAVA_ROLE_PROVIDER || java_role == JAVA_ROLE_CONSUMER_ONLY {
                group_a = members(&self.java_members, group.providers_offset, group.providers_len);
            }
        }
        let (go_group, go_role) = self.go_group_for(file);
        if let Some(group) = go_group {
            match go_role {
                GO_ROLE_NON_TEST => {
                    group_b = members(&self.go_members, group.non_test_offset, group.non_test_len);
                }
                GO_ROLE_WHITE_BOX => {
                    group_a = members(&self.go_members, group.non_test_offset, group.non_test_len);
                    group_b = members(&self.go_members, group.white_box_offset, group.white_box_len);
                }
                GO_ROLE_BLACK_BOX => {
                    group_b = members(&self.go_members, group.black_box_offset, group.black_box_len);
                }
                _ => {}
            }
        }
        (group_a, group_b)
    }

    fn reverse_group_slices(&self, file: CompactFileId) -> (&[CompactFileId], &[CompactFileId]) {
        let (mut group_a, mut group_b): (&[CompactFileId], &[CompactFileId]) = (&[], &[]);
        let (java_group, java_role) = self.java_group_for(file);
        if let Some(group) = java_group {
            if java_role == JAVA_ROLE_PROVIDER {
                group_a = members(&self.java_members, group.providers_offset, group.providers_len);
                group_b = members(&self.java_members, group.consumer_only_offset, group.consumer_only_len);
            }
        }
        let (go_group, go_role) = self.go_group_for(file);
        if let Some(group) = go_group {
            match go_role {
                GO_ROLE_NON_TEST => {
                    group_a = members(&self.go_members, group.non_test_offset, group.non_test_len);
                    group_b = members(&self.go_members, group.white_box_offset, group.white_box_len);
                }
                GO_ROLE_WHITE_BOX => {
                    group_b = members(&self.go_members, group.white_box_offset, group.white_box_len);
                }
                GO_ROLE_BLACK_BOX => {
                    group_b = members(&self.go_members, group.black_box_offset, group.black_box_len);
                }
                _ => {}
            }
        }
        (group_a, group_b)
    }

    /// Logical forward membership in the union relation yielded by
    /// `for_each_forward_dep_bounded`, without enumerating it. A self target is
    /// present only via an explicit self pair, matching the union iterator's
    /// self-exclusion for group sources. Requires `validate_structure` to have
    /// passed so group/explicit rows are sorted.
    pub fn logical_forward_contains(&self, file: CompactFileId, target: CompactFileId) -> bool {
        if self.explicit_forward_deps(file).binary_search(&target).is_ok() {
            return true;
        }
        if target == file {
            return false;
        }
        let (group_a, group_b) = self.forward_group_slices(file);
        group_a.binary_search(&target).is_ok() || group_b.binary_search(&target).is_ok()
    }

    /// Logical reverse membership in the union relation yielded by
    /// `for_each_reverse_dep_bounded`, without enumerating it. See
    /// `logical_forward_contains` for the self-target rule.
    pub fn logical_reverse_contains(&self, file: CompactFileId, target: CompactFileId) -> bool {
        if self.explicit_reverse_deps(file).binary_search(&target).is_ok() {
            return true;
        }
        if target == file {
            return false;
        }
        let (group_a, group_b) = self.reverse_group_slices(file);
        group_a.binary_search(&target).is_ok() || group_b.binary_search(&target).is_ok()
    }

    /// Expand transitive reverse dependencies over the union of old and new dependency
    /// relations in an explicit canonical-path reconciliation namespace. `seeds`,
    /// `surviving`, and the returned IDs are shared-namespace IDs, not generation-local
    /// compact file IDs.
    pub fn expand_transitive_dependents_union(
        old: &Self,
        new: &Self,
        reconciliation: &GenerationFileReconciliation,
        seeds: &[u32],
        surviving: &FileBitSet,
        max_queue: usize,
    ) -> Result<BudgetedVec<u32>, GenerationReconcileError> {
        if old.file_count as usize != reconciliation.old_len() {
            return Err(GenerationReconcileError::FileCountMismatch {
                generation: "old",
                store: old.file_count,
                reconciliation: reconciliation.old_len(),
            });
        }
        if new.file_count as usize != reconciliation.new_len() {
            return Err(GenerationReconcileError::FileCountMismatch {
                generation: "new",
                store: new.file_count,
                reconciliation: reconciliation.new_len(),
            });
        }
        if old.generation_binding != Some(reconciliation.old_binding) {
            return Err(GenerationReconcileError::NamespaceBindingMismatch { generation: "old" });
        }
        if new.generation_binding != Some(reconciliation.new_binding) {
            return Err(GenerationReconcileError::NamespaceBindingMismatch { generation: "new" });
        }
        if surviving.len() < reconciliation.shared_count() {
            return Err(GenerationReconcileError::InvalidNamespace {
                reason: "surviving bitset smaller than shared namespace",
            });
        }
        let shared_count = reconciliation.shared_count();
        let mut result_bits = FileBitSet::new(shared_count, &new.governor)?;
        let mut stamps = new.governor.budgeted_vec_with_capacity(
            shared_count,
            CapacityClass::TransientWorking,
            "dependency-closure",
            "visited-stamps",
        )?;
        stamps.try_resize(shared_count, 0u32)?;
        let mut queue = new.governor.budgeted_vec_with_capacity(
            seeds.len().min(max_queue),
            CapacityClass::TransientWorking,
            "dependency-closure",
            "dependent-worklist",
        )?;
        let mut stamp = 0u32;
        for seed in seeds {
            if *seed as usize >= shared_count {
                return Err(GenerationReconcileError::InvalidNamespace {
                    reason: "seed outside shared namespace",
                });
            }
            stamp = stamp.wrapping_add(1);
            if stamp == 0 {
                for v in stamps.as_mut_slice() {
                    *v = 0;
                }
                stamp = 1;
            }
            queue.clear();
            let mut head = 0usize;
            let enqueue =
                |candidate: u32, queue: &mut BudgetedVec<u32>, stamps: &mut BudgetedVec<u32>| {
                    if candidate == *seed || !surviving.contains(candidate as usize) {
                        return Ok(());
                    }
                    let idx = candidate as usize;
                    if stamps.as_slice()[idx] == stamp {
                        return Ok(());
                    }
                    if queue.len() >= max_queue {
                        return Err(ResourceBudgetError::CapacityExhausted {
                            kind: "dependency-closure-worklist",
                            actual: queue.len() as u64 + 1,
                            max: max_queue as u64,
                        });
                    }
                    stamps.as_mut_slice()[idx] = stamp;
                    queue.try_push(candidate)
                };
            for (store, is_old, seed_local) in [
                (old, true, reconciliation.shared_to_old(*seed)),
                (new, false, reconciliation.shared_to_new(*seed)),
            ] {
                let Some(seed_file) = seed_local else {
                    continue;
                };
                let mut iteration_error = None;
                store.for_each_reverse_dep_bounded(seed_file, usize::MAX, |candidate_local| {
                    let mapped = if is_old {
                        reconciliation.old_to_shared(candidate_local)
                    } else {
                        reconciliation.new_to_shared(candidate_local)
                    };
                    let Some(candidate) = mapped else {
                        iteration_error = Some(GenerationReconcileError::InvalidNamespace {
                            reason: "dependency ID outside generation mapping",
                        });
                        return false;
                    };
                    match enqueue(candidate, &mut queue, &mut stamps) {
                        Ok(()) => true,
                        Err(e) => {
                            iteration_error = Some(e.into());
                            false
                        }
                    }
                });
                if let Some(e) = iteration_error {
                    return Err(e);
                }
            }
            while head < queue.len() {
                let cur_shared = queue.as_slice()[head];
                head += 1;
                if result_bits.set(cur_shared as usize) {}
                for (store, is_old, local_cur) in [
                    (old, true, reconciliation.shared_to_old(cur_shared)),
                    (new, false, reconciliation.shared_to_new(cur_shared)),
                ] {
                    let Some(cur_file) = local_cur else { continue };
                    let mut iteration_error = None;
                    store.for_each_reverse_dep_bounded(cur_file, usize::MAX, |candidate_local| {
                        let mapped = if is_old {
                            reconciliation.old_to_shared(candidate_local)
                        } else {
                            reconciliation.new_to_shared(candidate_local)
                        };
                        let Some(candidate) = mapped else {
                            iteration_error = Some(GenerationReconcileError::InvalidNamespace {
                                reason: "dependency ID outside generation mapping",
                            });
                            return false;
                        };
                        match enqueue(candidate, &mut queue, &mut stamps) {
                            Ok(()) => true,
                            Err(e) => {
                                iteration_error = Some(e.into());
                                false
                            }
                        }
                    });
                    if let Some(e) = iteration_error {
                        return Err(e);
                    }
                }
            }
        }
        let mut out = new.governor.budgeted_vec_with_capacity(
            shared_count.min(max_queue),
            CapacityClass::TransientWorking,
            "dependency-closure",
            "dependent-result",
        )?;
        for idx in 0..shared_count {
            if result_bits.contains(idx) {
                out.try_push(idx as u32)?;
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource::ResourceBudgetConfig;
    use std::num::NonZeroU32;

    fn sid(n: u32) -> StringId {
        StringId(NonZeroU32::new(n).unwrap())
    }

    fn fid(n: u32) -> CompactFileId {
        CompactFileId(n)
    }

    fn governor() -> ResourceGovernor {
        ResourceGovernor::new(ResourceBudgetConfig::default())
    }

    fn collect_forward(store: &DependencyStore, file: u32) -> Vec<u32> {
        let mut out = Vec::new();
        store.for_each_forward_dep_bounded(fid(file), usize::MAX, |dep| {
            out.push(dep.0);
            true
        });
        out
    }

    fn collect_reverse(store: &DependencyStore, file: u32) -> Vec<u32> {
        let mut out = Vec::new();
        store.for_each_reverse_dep_bounded(fid(file), usize::MAX, |dep| {
            out.push(dep.0);
            true
        });
        out
    }

    #[test]
    fn java_provider_and_consumer_only_asymmetry() {
        let gov = governor();
        let mut store = DependencyStore::new(4, &gov).unwrap();
        store
            .install_java_group(sid(1), sid(2), &[fid(0), fid(1)], &[fid(2)])
            .unwrap();
        assert_eq!(collect_forward(&store, 0), vec![1]);
        assert_eq!(collect_forward(&store, 1), vec![0]);
        assert_eq!(collect_forward(&store, 2), vec![0, 1]);
        assert_eq!(collect_forward(&store, 3), Vec::<u32>::new());
        assert_eq!(collect_reverse(&store, 0), vec![1, 2]);
        assert_eq!(collect_reverse(&store, 1), vec![0, 2]);
        assert_eq!(collect_reverse(&store, 2), Vec::<u32>::new());
    }

    #[test]
    fn go_three_role_asymmetry() {
        let gov = governor();
        let mut store = DependencyStore::new(5, &gov).unwrap();
        store
            .install_go_group(
                sid(1),
                sid(2),
                &[fid(0), fid(1)],
                &[fid(2)],
                &[fid(3), fid(4)],
            )
            .unwrap();
        assert_eq!(collect_forward(&store, 0), vec![1]);
        assert_eq!(collect_forward(&store, 2), vec![0, 1]);
        assert_eq!(collect_forward(&store, 3), vec![4]);
        assert_eq!(collect_reverse(&store, 0), vec![1, 2]);
        assert_eq!(collect_reverse(&store, 1), vec![0, 2]);
        assert_eq!(collect_reverse(&store, 2), Vec::<u32>::new());
        assert_eq!(collect_reverse(&store, 3), vec![4]);
    }

    #[test]
    fn explicit_group_overlap_is_deduplicated_without_self_dependency() {
        let gov = governor();
        let mut store = DependencyStore::new(3, &gov).unwrap();
        store
            .install_java_group(sid(1), sid(2), &[fid(0), fid(1)], &[])
            .unwrap();
        let fwd = vec![(fid(0), fid(1)), (fid(0), fid(2))];
        let rev = vec![(fid(1), fid(0)), (fid(2), fid(0))];
        store.replace_explicit(&fwd, &rev, &[], &[]).unwrap();
        assert_eq!(collect_forward(&store, 0), vec![1, 2]);
        assert_eq!(collect_reverse(&store, 1), vec![0]);
        assert!(store.validate_symmetry().is_ok());
    }

    fn reconcile(
        old_paths: &[&str],
        new_paths: &[&str],
        gov: &ResourceGovernor,
    ) -> GenerationFileReconciliation {
        GenerationFileReconciliation::from_sorted_canonical_paths(old_paths, new_paths, gov)
            .unwrap()
    }

    fn bound_store(paths: &[&str], gov: &ResourceGovernor) -> DependencyStore {
        DependencyStore::new_for_canonical_paths(paths.iter().copied(), gov).unwrap()
    }

    #[test]
    fn transitive_dependents_union_covers_old_and_new_membership() {
        let gov = governor();
        let paths = ["a", "b", "c", "d"];
        let rec = reconcile(&paths, &paths, &gov);
        let mut old = bound_store(&paths, &gov);
        old.install_java_group(sid(1), sid(2), &[fid(0), fid(1)], &[fid(2)])
            .unwrap();
        let mut new = bound_store(&paths, &gov);
        new.install_java_group(sid(1), sid(2), &[fid(0)], &[fid(2)])
            .unwrap();
        let surviving = rec.surviving_new_file_bitset(&gov).unwrap();
        let result = DependencyStore::expand_transitive_dependents_union(
            &old,
            &new,
            &rec,
            &[0],
            &surviving,
            16,
        )
        .unwrap();
        assert_eq!(result.as_slice(), &[1, 2]);
    }

    #[test]
    fn generation_reconciliation_handles_same_count_replacement_and_id_shift() {
        let gov = governor();
        let old_paths = ["a.py", "b.py", "c.py"];
        let new_paths = ["a.py", "c.py", "d.py"];
        let rec = reconcile(&old_paths, &new_paths, &gov);
        assert_eq!(rec.shared_count(), 4);
        // Shared namespace union order: a=0, b=1, c=2, d=3. File c is old ID 2 but new ID 1.
        let mut old = bound_store(&old_paths, &gov);
        let old_fwd = [(fid(2), fid(1))]; // old c depends on removed b
        let old_rev = [(fid(1), fid(2))];
        old.replace_explicit(&old_fwd, &old_rev, &[], &[]).unwrap();
        let mut new = bound_store(&new_paths, &gov);
        let new_fwd = [(fid(2), fid(1))]; // new d depends on shifted c
        let new_rev = [(fid(1), fid(2))];
        new.replace_explicit(&new_fwd, &new_rev, &[], &[]).unwrap();
        let surviving = rec.surviving_new_file_bitset(&gov).unwrap();
        let old_seed_removed_b = DependencyStore::expand_transitive_dependents_union(
            &old,
            &new,
            &rec,
            &[1],
            &surviving,
            16,
        )
        .unwrap();
        assert_eq!(
            old_seed_removed_b.as_slice(),
            &[2, 3],
            "old-only dependent c and its new transitive dependent d must survive ID shift"
        );
        let new_seed_shifted_c = DependencyStore::expand_transitive_dependents_union(
            &old,
            &new,
            &rec,
            &[2],
            &surviving,
            16,
        )
        .unwrap();
        assert_eq!(
            new_seed_shifted_c.as_slice(),
            &[3],
            "new-only reverse dependent d must be reached through shifted ID"
        );
    }

    #[test]
    fn generation_reconciliation_covers_role_changes_and_overlap() {
        let gov = governor();
        let old_paths = ["src/A.java", "src/B.java", "src/C.java"];
        let new_paths = ["src/A.java", "src/B.java", "src/C.java"];
        let rec = reconcile(&old_paths, &new_paths, &gov);
        let mut old = bound_store(&old_paths, &gov);
        old.install_java_group(sid(1), sid(2), &[fid(0), fid(1)], &[fid(2)])
            .unwrap();
        let mut new = bound_store(&new_paths, &gov);
        // B becomes consumer-only; explicit overlap with A -> C remains deduplicated in logical queries.
        new.install_java_group(sid(1), sid(2), &[fid(0)], &[fid(1), fid(2)])
            .unwrap();
        let fwd = [(fid(0), fid(2))];
        let rev = [(fid(2), fid(0))];
        new.replace_explicit(&fwd, &rev, &[], &[]).unwrap();
        let surviving = rec.surviving_new_file_bitset(&gov).unwrap();
        let result = DependencyStore::expand_transitive_dependents_union(
            &old,
            &new,
            &rec,
            &[0],
            &surviving,
            16,
        )
        .unwrap();
        assert_eq!(
            result.as_slice(),
            &[1, 2],
            "old provider relation and new consumer relation must union"
        );
    }

    #[test]
    fn generation_reconciliation_rejects_mismatched_or_invalid_namespaces() {
        let gov = governor();
        assert!(
            GenerationFileReconciliation::from_sorted_canonical_paths(&["b", "a"], &["a"], &gov)
                .is_err()
        );
        assert!(
            GenerationFileReconciliation::from_sorted_canonical_paths(&["a", "a"], &["a"], &gov)
                .is_err()
        );
        let rec = reconcile(&["a", "b"], &["a", "b"], &gov);
        let store2 = bound_store(&["a", "b"], &gov);
        let store1 = bound_store(&["a"], &gov);
        let surviving = rec.surviving_new_file_bitset(&gov).unwrap();
        assert!(
            DependencyStore::expand_transitive_dependents_union(
                &store1,
                &store2,
                &rec,
                &[0],
                &surviving,
                16
            )
            .is_err()
        );
        assert!(
            DependencyStore::expand_transitive_dependents_union(
                &store2,
                &store2,
                &rec,
                &[2],
                &surviving,
                16
            )
            .is_err()
        );
    }

    #[test]
    fn generation_reconciliation_rejects_same_count_wrong_namespace() {
        let gov = governor();
        let old_paths = ["a.py", "b.py"];
        let new_paths = ["a.py", "c.py"];
        let wrong_same_count_old = ["x.py", "y.py"];
        let correct = reconcile(&old_paths, &new_paths, &gov);
        let wrong = GenerationFileReconciliation::from_sorted_canonical_paths(
            &wrong_same_count_old,
            &new_paths,
            &gov,
        )
        .unwrap();
        let old = bound_store(&old_paths, &gov);
        let new = bound_store(&new_paths, &gov);
        let surviving_correct = correct.surviving_new_file_bitset(&gov).unwrap();
        let surviving_wrong = wrong.surviving_new_file_bitset(&gov).unwrap();
        assert!(
            DependencyStore::expand_transitive_dependents_union(
                &old,
                &new,
                &correct,
                &[0],
                &surviving_correct,
                16
            )
            .is_ok()
        );
        let err = DependencyStore::expand_transitive_dependents_union(
            &old,
            &new,
            &wrong,
            &[0],
            &surviving_wrong,
            16,
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                GenerationReconcileError::NamespaceBindingMismatch { generation: "old" }
            ),
            "wrong same-count namespace must be rejected: {err}"
        );
        let unbound = DependencyStore::new(2, &gov).unwrap();
        assert!(
            DependencyStore::expand_transitive_dependents_union(
                &unbound,
                &new,
                &correct,
                &[0],
                &surviving_correct,
                16
            )
            .is_err()
        );
    }

    #[test]
    fn compression_validation_is_structural_and_large_group_queries_are_bounded() {
        let gov = governor();
        let n = 512u32;
        let mut store = DependencyStore::new(n, &gov).unwrap();
        let members: Vec<CompactFileId> = (0..n).map(fid).collect();
        store
            .install_java_group(sid(1), sid(2), &members, &[])
            .unwrap();
        assert!(
            store.validate_symmetry().is_ok(),
            "dense compressed group must validate structurally without pairwise expansion"
        );
        let mut count = 0usize;
        let yielded = store.for_each_forward_dep_bounded(fid(0), 7, |_| {
            count += 1;
            true
        });
        assert_eq!(yielded, 7);
        assert_eq!(count, 7);
        assert_eq!(collect_forward(&store, 0).len(), (n - 1) as usize);
    }

    #[test]
    fn compression_validation_detects_explicit_and_group_invariant_mutations() {
        let gov = governor();
        let mut store = DependencyStore::new(3, &gov).unwrap();
        store
            .install_java_group(sid(1), sid(2), &[fid(0), fid(1)], &[])
            .unwrap();
        assert!(store.validate_symmetry().is_ok());
        store.java_members.as_mut_slice()[0] = fid(2);
        assert!(store.validate_symmetry().is_err());

        let mut dup = DependencyStore::new(4, &gov).unwrap();
        dup.install_java_group(sid(1), sid(2), &[fid(0)], &[])
            .unwrap();
        dup.java_groups
            .try_push(crate::dep_store::JavaPkgGroupRec {
                module_root: sid(1),
                declared_package: sid(2),
                providers_offset: 0,
                providers_len: 1,
                consumer_only_offset: 1,
                consumer_only_len: 0,
            })
            .unwrap();
        assert!(dup.validate_symmetry().is_err());
    }
}
