use crate::arena::StringId;
use crate::ir::IrInvariantError;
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
            governor: governor.clone(),
        })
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
        let mut keys = self.governor.budgeted_vec_with_capacity(
            waiters.len(),
            CapacityClass::PersistentGraph,
            "dependency-store",
            "waiter-keys-replacement",
        )?;
        let mut offsets = self.governor.budgeted_vec_with_capacity(
            waiters.len() + 1,
            CapacityClass::PersistentGraph,
            "dependency-store",
            "waiter-offsets-replacement",
        )?;
        offsets.try_resize(waiters.len() + 1, 0u32)?;
        let total_files: usize = waiters.iter().map(|(_, files)| files.len()).sum();
        let mut waiting = self.governor.budgeted_vec_with_capacity(
            total_files,
            CapacityClass::PersistentGraph,
            "dependency-store",
            "waiting-files-replacement",
        )?;
        for (idx, (key, files)) in waiters.iter().enumerate() {
            keys.try_push(*key)?;
            offsets.as_mut_slice()[idx] = waiting.len() as u32;
            for file in files {
                waiting.try_push(*file)?;
            }
        }
        offsets.as_mut_slice()[waiters.len()] = waiting.len() as u32;
        std::mem::swap(&mut self.waiter_keys, &mut keys);
        std::mem::swap(&mut self.waiter_offsets, &mut offsets);
        std::mem::swap(&mut self.waiting_files, &mut waiting);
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

    pub fn validate_symmetry(&self) -> Result<(), IrInvariantError> {
        for file in 0..self.file_count {
            let file_id = CompactFileId(file);
            let mut logical_fwd = Vec::new();
            self.for_each_forward_dep_bounded(file_id, usize::MAX, |dep| {
                logical_fwd.push(dep);
                true
            });
            for dep in logical_fwd {
                let mut reverse_contains = false;
                self.for_each_reverse_dep_bounded(dep, usize::MAX, |src| {
                    if src == file_id {
                        reverse_contains = true;
                    }
                    !reverse_contains
                });
                if !reverse_contains {
                    return Err(IrInvariantError::ReverseDepMismatch {
                        file: format!("f{file}"),
                        target: format!("f{}", dep.0),
                    });
                }
            }
            let mut logical_rev = Vec::new();
            self.for_each_reverse_dep_bounded(file_id, usize::MAX, |src| {
                logical_rev.push(src);
                true
            });
            for src in logical_rev {
                let mut forward_contains = false;
                self.for_each_forward_dep_bounded(src, usize::MAX, |dep| {
                    if dep == file_id {
                        forward_contains = true;
                    }
                    !forward_contains
                });
                if !forward_contains {
                    return Err(IrInvariantError::ReverseDepMismatch {
                        file: format!("f{}", src.0),
                        target: format!("f{file}"),
                    });
                }
            }
        }
        Ok(())
    }

    pub fn expand_transitive_dependents_union(
        old: &Self,
        new: &Self,
        seeds: &[CompactFileId],
        surviving: &FileBitSet,
        max_queue: usize,
    ) -> Result<BudgetedVec<CompactFileId>, ResourceBudgetError> {
        if old.file_count != new.file_count || surviving.len() < new.file_count as usize {
            return Err(ResourceBudgetError::CapacityExhausted {
                kind: "dependency-closure-file-count",
                actual: old.file_count as u64,
                max: new.file_count as u64,
            });
        }
        let file_count = new.file_count as usize;
        let mut result_bits = FileBitSet::new(file_count, &new.governor)?;
        let mut stamps = new.governor.budgeted_vec_with_capacity(
            file_count,
            CapacityClass::TransientWorking,
            "dependency-closure",
            "visited-stamps",
        )?;
        stamps.try_resize(file_count, 0u32)?;
        let mut queue = new.governor.budgeted_vec_with_capacity(
            seeds.len().min(max_queue),
            CapacityClass::TransientWorking,
            "dependency-closure",
            "dependent-worklist",
        )?;
        let mut stamp = 0u32;
        for seed in seeds {
            if seed.0 as usize >= file_count {
                continue;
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
            {
                let enqueue = |candidate: CompactFileId, queue: &mut BudgetedVec<CompactFileId>, stamps: &mut BudgetedVec<u32>| {
                    if candidate == *seed || !surviving.contains(candidate.0 as usize) {
                        return Ok(());
                    }
                    let idx = candidate.0 as usize;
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
                for store in [old, new] {
                    let mut iteration_error = None;
                    store.for_each_reverse_dep_bounded(*seed, usize::MAX, |candidate| {
                        match enqueue(candidate, &mut queue, &mut stamps) {
                            Ok(()) => true,
                            Err(e) => {
                                iteration_error = Some(e);
                                false
                            }
                        }
                    });
                    if let Some(e) = iteration_error {
                        return Err(e);
                    }
                }
                while head < queue.len() {
                    let cur = queue.as_slice()[head];
                    head += 1;
                    if result_bits.set(cur.0 as usize) {}
                    for store in [old, new] {
                        let mut iteration_error = None;
                        store.for_each_reverse_dep_bounded(cur, usize::MAX, |candidate| {
                            match enqueue(candidate, &mut queue, &mut stamps) {
                                Ok(()) => true,
                                Err(e) => {
                                    iteration_error = Some(e);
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
        }
        let mut out = new.governor.budgeted_vec_with_capacity(
            file_count.min(max_queue),
            CapacityClass::TransientWorking,
            "dependency-closure",
            "dependent-result",
        )?;
        for idx in 0..file_count {
            if result_bits.contains(idx) {
                out.try_push(CompactFileId(idx as u32))?;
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
            .install_go_group(sid(1), sid(2), &[fid(0), fid(1)], &[fid(2)], &[fid(3), fid(4)])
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

    #[test]
    fn transitive_dependents_union_covers_old_and_new_membership() {
        let gov = governor();
        let mut old = DependencyStore::new(4, &gov).unwrap();
        old.install_java_group(sid(1), sid(2), &[fid(0), fid(1)], &[fid(2)])
            .unwrap();
        let mut new = DependencyStore::new(4, &gov).unwrap();
        new.install_java_group(sid(1), sid(2), &[fid(0)], &[fid(2)])
            .unwrap();
        let mut surviving = FileBitSet::new(4, &gov).unwrap();
        for idx in 0..4 { surviving.set(idx); }
        let result = DependencyStore::expand_transitive_dependents_union(
            &old,
            &new,
            &[fid(0)],
            &surviving,
            16,
        )
        .unwrap();
        let got: Vec<u32> = result.as_slice().iter().map(|f| f.0).collect();
        assert_eq!(got, vec![1, 2]);
    }
}
